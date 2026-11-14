package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.dto.common.PageResponse;
import com.flarefitness.backend.dto.siem.PreventionDtos;
import com.flarefitness.backend.exception.BadRequestException;
import com.flarefitness.backend.exception.ConflictException;
import com.flarefitness.backend.exception.ResourceNotFoundException;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.service.AuditLogService;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** SOC control plane for manual IP blocks and archived prevention evidence. */
@Service
public class SiemPreventionService {
    @org.springframework.beans.factory.annotation.Autowired private SocChangeFeed changes;
    private static final String EMPTY_POLICY = "{\"signatures\":[],\"blocks\":[]}";

    @org.springframework.beans.factory.annotation.Value("${siem.prevention.recurrence-mode:OBSERVE}")
    private String recurrenceMode = "OBSERVE";
    @org.springframework.beans.factory.annotation.Value("${siem.prevention.protected-ips:}")
    private String protectedIps = "";
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final SiemIncidentRepository incidents;
    private final AuditLogService audit;
    private final SiemIpIntelligenceWorker intelligenceWorker;
    private final SiemPreventionGateway gateway;
    private final boolean demoEnabled;
    @org.springframework.beans.factory.annotation.Autowired private SiemAccountContextService accountContexts;

    public SiemPreventionService(JdbcTemplate jdbc, ObjectMapper mapper,
                                 SiemIncidentRepository incidents, AuditLogService audit,
                                 SiemIpIntelligenceWorker intelligenceWorker,
                                 SiemPreventionGateway gateway,
                                 @org.springframework.beans.factory.annotation.Value(
                                     "${siem.prevention.demo-enabled:false}") boolean demoEnabled) {
        this.jdbc = jdbc;
        this.mapper = mapper;
        this.incidents = incidents;
        this.audit = audit;
        this.intelligenceWorker = intelligenceWorker;
        this.gateway = gateway;
        this.demoEnabled = demoEnabled;
    }

    @jakarta.annotation.PostConstruct
    void validateRecurrenceConfiguration() {
        if(!Set.of("OBSERVE","TEMPORARY","ENFORCE").contains(recurrenceMode))
            throw new IllegalStateException("Invalid recurrence mode.");
        java.util.Arrays.stream(protectedIps.split(",")).map(String::trim).filter(v->!v.isBlank()).forEach(SiemPreventionService::canonicalManagementIp);
    }

    @Transactional
    public Map<String, Object> activePolicy() {
        try {
            Map<String,Object> latest=jdbc.queryForObject("""
                    SELECT version,checksum,policy_json FROM siem_prevention_policies
                    ORDER BY version DESC LIMIT 1
                    """, (row, number) -> Map.of(
                    "version", row.getLong("version"),
                    "checksum", row.getString("checksum"),
                    "policy_json", row.getString("policy_json")));
            try {
                if(mapper.readTree((String)latest.get("policy_json")).path("schema_version").asInt(1)<2 || mapper.readTree((String)latest.get("policy_json")).path("signatures").size()>0){
                    publish();
                    return jdbc.queryForObject("SELECT version,checksum,policy_json FROM siem_prevention_policies ORDER BY version DESC LIMIT 1",
                        (row,n)->Map.of("version",row.getLong("version"),"checksum",row.getString("checksum"),"policy_json",row.getString("policy_json")));
                }
            } catch(JsonProcessingException e){throw new IllegalStateException("Invalid stored policy.",e);}
            return latest;
        } catch (EmptyResultDataAccessException absent) {
            jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
            try {
                return jdbc.queryForObject("""
                        SELECT version,checksum,policy_json FROM siem_prevention_policies
                        ORDER BY version DESC LIMIT 1
                        """, (row, number) -> Map.of("version", row.getLong("version"),
                        "checksum", row.getString("checksum"),
                        "policy_json", row.getString("policy_json")));
            } catch (EmptyResultDataAccessException stillAbsent) {
                String checksum = sha256(EMPTY_POLICY);
                jdbc.update("""
                        INSERT INTO siem_prevention_policies (checksum,policy_json,published_at)
                        VALUES (?,?,?)
                        """, checksum, EMPTY_POLICY, LocalDateTime.now(ZoneOffset.UTC));
                return jdbc.queryForObject("""
                        SELECT version,checksum,policy_json FROM siem_prevention_policies
                        ORDER BY version DESC LIMIT 1
                        """, (row, number) -> Map.of("version", row.getLong("version"),
                        "checksum", row.getString("checksum"),
                        "policy_json", row.getString("policy_json")));
            }
        }
    }

    @Transactional
    public void acknowledge(long version, String checksum) {
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        int changed = jdbc.update("""
                UPDATE siem_prevention_policies SET acknowledged_at=?
                WHERE version=? AND checksum=?
                """, now, version, checksum);
        if (changed != 1 && version != 0) {
            throw new BadRequestException("Unknown prevention policy acknowledgement.");
        }
        Long latest = jdbc.queryForObject("SELECT MAX(version) FROM siem_prevention_policies", Long.class);
        if (latest == null || version != latest) return;
        jdbc.update("UPDATE siem_attack_signatures SET status='DISABLED',updated_at=?,version=version+1 WHERE status IN ('ACTIVE','PUBLISHING','DEACTIVATING')",now);
    }

    @Transactional
    public PreventionDtos.PreventionStatus status(Authentication authentication) {
        actor(authentication);
        Map<String, Object> latest = activePolicy();
        Long applied = jdbc.query("""
                SELECT version FROM siem_prevention_policies
                WHERE acknowledged_at IS NOT NULL ORDER BY version DESC LIMIT 1
                """, row -> row.next() ? row.getLong(1) : null);
        Long blocks = jdbc.queryForObject("""
                SELECT COUNT(*) FROM siem_ip_blocks WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)
                """, Long.class, LocalDateTime.now(ZoneOffset.UTC));
        Long denied = jdbc.queryForObject("""
                SELECT COALESCE(SUM(decision_count),0) FROM (
                    SELECT trace_id,
                        MAX(CASE WHEN event_type='AUTO_BLOCK' THEN 0
                                 WHEN event_type='RATE_LIMIT' THEN signal_count ELSE 1 END) AS decision_count
                    FROM siem_prevention_events
                    WHERE action IN ('DENY','THROTTLE') AND occurred_at>=?
                    GROUP BY trace_id
                ) AS decisions
                """, Long.class, LocalDateTime.now(ZoneOffset.UTC).minusHours(24));
        Long pendingLookups = jdbc.queryForObject("""
                SELECT COUNT(*) FROM siem_ip_lookup_requests
                WHERE status IN ('PENDING','RUNNING')
                """, Long.class);
        long published = (long) latest.get("version");
        SiemPreventionGateway.GatewayHealth health = gateway.health();
        String state = !health.available() ? "OFFLINE"
                : !"UP".equals(health.redisState()) ? "DEGRADED_REDIS"
                : applied != null && applied == published && health.version() == published
                    ? "APPLIED" : "PENDING";
        return new PreventionDtos.PreventionStatus(published, applied,
                0, blocks, denied, pendingLookups, state,
                intelligenceWorker.providerState("IPINFO"),
                intelligenceWorker.providerState("ABUSEIPDB"));
    }

    @Transactional(readOnly = true)
    public PageResponse<PreventionDtos.IpBlock> ipBlocks(int page, int size, Authentication authentication) {
        actor(authentication);
        if (page < 0 || size < 1 || size > 100) throw new BadRequestException("Invalid IP block page.");
        long count = jdbc.queryForObject("SELECT COUNT(*) FROM siem_ip_blocks", Long.class);
        List<PreventionDtos.IpBlock> rows = jdbc.query(
                "SELECT * FROM siem_ip_blocks ORDER BY started_at DESC,id LIMIT ? OFFSET ?",
                BLOCK_MAPPER, size, (long) page * size);
        return PageResponse.from(new PageImpl<>(rows, PageRequest.of(page, size), count));
    }

    @Transactional
    public PreventionDtos.IpBlock createIpBlock(PreventionDtos.CreateIpBlock input,
                                                 Authentication authentication) {
        String actorId = higherTier(authentication);
        String ip = canonicalPublicIp(input.ipAddress());
        if (input.durationMinutes() == null || input.durationMinutes() < 1
                || input.durationMinutes() > 1440) {
            throw new BadRequestException("IP block duration must be 1 to 1440 minutes.");
        }
        if (input.reason() == null || input.reason().trim().length() < 10
                || input.reason().trim().length() > 500) {
            throw new BadRequestException("A reason between 10 and 500 characters is required.");
        }
        if (input.incidentId() != null && !input.incidentId().isBlank()
                && !incidents.existsById(input.incidentId())) {
            throw new ResourceNotFoundException("Incident not found.");
        }
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
        long existing = jdbc.queryForObject("""
                SELECT COUNT(*) FROM siem_ip_blocks
                WHERE ip_address=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)
                """, Long.class, ip, LocalDateTime.now(ZoneOffset.UTC));
        if (existing != 0) throw new ConflictException("IP already has an active block.");
        String id = "ip-block-" + UUID.randomUUID();
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update("""
                INSERT INTO siem_ip_blocks
                    (id,ip_address,reason,source_type,incident_id,created_by_user_id,
                     started_at,expires_at,version)
                VALUES (?,?,?,'MANUAL',?,?,?,?,0)
                """, id, ip, input.reason().trim(), blankToNull(input.incidentId()),
                actorId, now, now.plusMinutes(input.durationMinutes()));
        publish();
        audit.success("SIEM_IP_BLOCK_CREATED", actorId, null, "IP_BLOCK", id);
        if(changes!=null)changes.record("IP_BLOCK",id,0);
        return requireBlock(id);
    }

    @Transactional
    public PreventionDtos.IpBlock revokeIpBlock(String id, long expectedVersion,
                                                 Authentication authentication) {
        String actorId = higherTier(authentication);
        PreventionDtos.IpBlock existing = requireBlock(id);
        if (existing.version() != expectedVersion) {
            throw new ConflictException("IP block changed; refresh first.");
        }
        if (existing.revokedAt() != null) return existing;
        if(existing.expiresAt()==null && jdbc.queryForObject("SELECT revoke_reason FROM siem_ip_blocks WHERE id=?",String.class,id)==null)
            throw new BadRequestException("Use the reasoned prevention/blocks revoke endpoint for UNTIL_REVOKED blocks.");
        int changed = jdbc.update("""
                UPDATE siem_ip_blocks
                SET revoked_at=?,revoked_by_user_id=?,version=version+1
                WHERE id=? AND version=?
                """, LocalDateTime.now(ZoneOffset.UTC), actorId, id, expectedVersion);
        if (changed != 1) throw new ConflictException("IP block changed; refresh first.");
        publish();
        audit.success("SIEM_IP_BLOCK_REVOKED", actorId, null, "IP_BLOCK", id);
        if(changes!=null)changes.record("IP_BLOCK",id,0);
        return requireBlock(id);
    }

    @Transactional(readOnly = true)
    public List<PreventionDtos.IpIntelligence> intelligence(String address, Authentication authentication) {
        actor(authentication);
        String ip = canonicalPublicIp(address);
        return jdbc.query("""
                SELECT * FROM siem_ip_intelligence WHERE ip_address=? ORDER BY provider
                """, INTELLIGENCE_MAPPER, ip);
    }

    @Transactional(readOnly = true)
    public List<PreventionDtos.IpIntelligence> incidentIntelligence(String incidentId,
                                                                    Authentication authentication) {
        actor(authentication);
        var incident = incidents.findById(incidentId)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found."));
        if (incident.getSourceIp() == null || incident.getSourceIp().isBlank()) return List.of();
        try {
            return intelligence(incident.getSourceIp(), authentication);
        } catch (BadRequestException reservedOrInvalid) {
            return List.of();
        }
    }

    @Transactional(readOnly = true)
    public List<PreventionDtos.IpIntelligence> demoIntelligence(Authentication authentication) {
        actor(authentication);
        if (!demoEnabled) throw new ResourceNotFoundException("Local demo intelligence is disabled.");
        return jdbc.query("""
                SELECT * FROM siem_ip_intelligence
                WHERE ip_address='203.0.113.55' AND data_provenance='DEMO_ONLY'
                ORDER BY provider
                """, INTELLIGENCE_MAPPER);
    }

    @Transactional
    public List<PreventionDtos.IpIntelligence> seedDemoIntelligence(Authentication authentication) {
        String actorId = actor(authentication);
        CurrentUserPrincipal principal = (CurrentUserPrincipal) authentication.getPrincipal();
        if (!demoEnabled || !"ROLE_ADMIN".equals(
                CurrentUserPrincipal.toAuthority(principal.getUser().getRole()))) {
            throw new AccessDeniedException("Only a local-lab Admin may seed demo intelligence.");
        }
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        for (String provider : List.of("IPINFO", "ABUSEIPDB")) {
            jdbc.update("""
                    INSERT INTO siem_ip_intelligence
                        (id,ip_address,provider,status,country_code,asn,as_name,
                         anonymous_flag,hosting_flag,abuse_score,total_reports,
                         distinct_reporters,observed_at,expires_at,data_provenance)
                    VALUES (?,'203.0.113.55',?,'DEMO','ZZ','AS64500',
                            'Synthetic TEST-NET fixture',NULL,NULL,?,?,?,?,?,'DEMO_ONLY')
                    ON DUPLICATE KEY UPDATE
                        status='DEMO',country_code='ZZ',asn='AS64500',
                        as_name='Synthetic TEST-NET fixture',anonymous_flag=NULL,
                        hosting_flag=NULL,abuse_score=VALUES(abuse_score),
                        total_reports=VALUES(total_reports),
                        distinct_reporters=VALUES(distinct_reporters),
                        observed_at=VALUES(observed_at),expires_at=VALUES(expires_at),
                        data_provenance='DEMO_ONLY'
                    """, "ip-intel-" + UUID.randomUUID(), provider,
                    "ABUSEIPDB".equals(provider) ? 80 : null,
                    "ABUSEIPDB".equals(provider) ? 4 : null,
                    "ABUSEIPDB".equals(provider) ? 2 : null,
                    now, now.plusHours(1));
        }
        audit.success("SIEM_DEMO_IP_INTELLIGENCE_SEEDED", actorId, null,
                "DEMO_INTELLIGENCE", "203.0.113.55");
        return demoIntelligence(authentication);
    }

    @Transactional
    public String requestLookup(String address, String reason, Authentication authentication) {
        String actorId = actor(authentication);
        return enqueueLookup(address, reason, actorId);
    }

    @Transactional
    public void requestLookupForSignal(String address, String reason) {
        try {
            enqueueLookup(address, reason, null);
        } catch (BadRequestException ignored) {
            // Internal, loopback and test fixture addresses are never sent to providers.
        }
    }

    private String enqueueLookup(String address, String reason, String actorId) {
        String ip = canonicalPublicIp(address);
        String cleanReason = String.valueOf(reason == null ? "" : reason).trim();
        if (cleanReason.isBlank() || cleanReason.length() > 80
                || !cleanReason.matches("[A-Za-z0-9 _-]+")) {
            throw new BadRequestException("Invalid lookup reason.");
        }
        // Serialize queue admission across processes using the existing policy
        // mutex. A locking read also sees a winner committed after an enclosing
        // REPEATABLE READ transaction established its snapshot.
        jdbc.queryForObject("SELECT id FROM siem_prevention_policy_lock WHERE id=1 FOR UPDATE", Integer.class);
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        List<String> recent = jdbc.query("""
                SELECT id FROM siem_ip_lookup_requests
                WHERE ip_address=? AND requested_at>? ORDER BY requested_at DESC LIMIT 1 FOR UPDATE
                """, (row, ignored) -> row.getString(1), ip, now.minusMinutes(5));
        if (!recent.isEmpty()) return recent.getFirst();
        String id = "ip-lookup-" + UUID.randomUUID();
        jdbc.update("""
                INSERT INTO siem_ip_lookup_requests
                    (id,ip_address,reason,requested_by_user_id,status,requested_at)
                VALUES (?,?,?,?,'PENDING',?)
                """, id, ip, cleanReason, actorId, now);
        if (actorId != null) audit.success("SIEM_IP_LOOKUP_REQUESTED", actorId, null, "IP_LOOKUP", id);
        return id;
    }

    @Transactional(readOnly=true) public PreventionDtos.IpBlock blockById(String id,Authentication authentication){actor(authentication);return requireBlock(id);}
    private PreventionDtos.IpBlock requireBlock(String id) {
        try {
            return jdbc.queryForObject("SELECT * FROM siem_ip_blocks WHERE id=?", BLOCK_MAPPER, id);
        } catch (EmptyResultDataAccessException absent) {
            throw new ResourceNotFoundException("IP block not found.");
        }
    }

    private static final RowMapper<PreventionDtos.IpBlock> BLOCK_MAPPER =
            (row, ignored) -> new PreventionDtos.IpBlock(
                    row.getString("id"), row.getString("ip_address"),
                    row.getString("reason"), row.getString("source_type"),
                    row.getString("incident_id"), row.getString("created_by_user_id"),
                    row.getString("revoked_by_user_id"), timestamp(row, "started_at"),
                    timestamp(row, "expires_at"), timestamp(row, "revoked_at"),
                    row.getLong("version"));

    private static final RowMapper<PreventionDtos.IpIntelligence> INTELLIGENCE_MAPPER =
            (row, ignored) -> {
                LocalDateTime expires = timestamp(row, "expires_at");
                String status = row.getString("status");
                if (expires != null && expires.isBefore(LocalDateTime.now(ZoneOffset.UTC))) status = "STALE";
                return new PreventionDtos.IpIntelligence(
                        row.getString("ip_address"), row.getString("provider"), status,
                        row.getString("country_code"), row.getString("asn"), row.getString("as_name"),
                        nullableBoolean(row, "anonymous_flag"), nullableBoolean(row, "hosting_flag"),
                        nullableInt(row, "abuse_score"), nullableInt(row, "total_reports"),
                        nullableInt(row, "distinct_reporters"), timestamp(row, "observed_at"), expires,
                        row.getString("data_provenance"));
            };

    private static Boolean nullableBoolean(ResultSet row, String column) throws SQLException {
        boolean value = row.getBoolean(column);
        return row.wasNull() ? null : value;
    }

    private static Integer nullableInt(ResultSet row, String column) throws SQLException {
        int value = row.getInt(column);
        return row.wasNull() ? null : value;
    }

    /** Reject names and reserved space before any external lookup or global block. */
    public static String canonicalPublicIp(String text) {
        String value = String.valueOf(text == null ? "" : text).trim();
        if (value.isBlank() || value.length() > 45
                || !value.matches("[0-9A-Fa-f:.]+")) {
            throw new BadRequestException("A public numeric IP address is required.");
        }
        try {
            InetAddress ip;
            if (value.indexOf(':') < 0) {
                String[] parts = value.split("\\.", -1);
                if (parts.length != 4) throw new BadRequestException("Invalid IPv4 address.");
                byte[] bytes = new byte[4];
                for (int i = 0; i < 4; i++) {
                    if (parts[i].isBlank() || parts[i].length() > 3
                            || (parts[i].length() > 1 && parts[i].startsWith("0"))) {
                        throw new BadRequestException("Invalid IPv4 address.");
                    }
                    int part = Integer.parseInt(parts[i]);
                    if (part < 0 || part > 255) throw new BadRequestException("Invalid IPv4 address.");
                    bytes[i] = (byte) part;
                }
                ip = InetAddress.getByAddress(bytes);
            } else {
                ip = InetAddress.getByName(value);
            }
            if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isLinkLocalAddress()
                    || ip.isSiteLocalAddress() || ip.isMulticastAddress()) {
                throw new BadRequestException("Private or reserved IP is not eligible.");
            }
            byte[] bytes = ip.getAddress();
            if (ip instanceof Inet4Address && (
                    (bytes[0] & 0xff) == 0 || (bytes[0] & 0xff) >= 224
                    || ((bytes[0] & 0xff) == 100 && ((bytes[1] & 0xff) & 0xc0) == 64)
                    || ((bytes[0] & 0xff) == 192 && (bytes[1] & 0xff) == 0 && (bytes[2] & 0xff) == 2)
                    || ((bytes[0] & 0xff) == 198 && (bytes[1] & 0xff) == 51 && (bytes[2] & 0xff) == 100)
                    || ((bytes[0] & 0xff) == 203 && (bytes[1] & 0xff) == 0 && (bytes[2] & 0xff) == 113)
                    || ((bytes[0] & 0xff) == 198 && ((bytes[1] & 0xff) & 0xfe) == 18))) {
                throw new BadRequestException("Reserved IP is not eligible.");
            }
            if (ip instanceof Inet6Address && (
                    ((bytes[0] & 0xfe) == 0xfc)
                    || (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == (byte) 0xb8))) {
                throw new BadRequestException("Reserved IPv6 address is not eligible.");
            }
            return ip.getHostAddress();
        } catch (UnknownHostException | NumberFormatException exception) {
            throw new BadRequestException("Invalid public IP address.");
        }
    }

    @Transactional
    public void ensureManualPolicy() {
        var policies=jdbc.query("SELECT policy_json FROM siem_prevention_policies ORDER BY version DESC LIMIT 1",(r,n)->r.getString(1));
        try {if(policies.isEmpty() || mapper.readTree(policies.getFirst()).path("signatures").size()>0)publish();}
        catch(JsonProcessingException invalid){throw new IllegalStateException("Invalid prevention policy",invalid);}
    }
    private void publish() {
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
        List<Map<String,Object>> signatures=List.of();
        Long activeBlockCount = jdbc.queryForObject("""
                SELECT COUNT(*) FROM siem_ip_blocks
                WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)
                """, Long.class, LocalDateTime.now(ZoneOffset.UTC));
        Long revokedOverrideCount = jdbc.queryForObject("""
                SELECT COUNT(*) FROM siem_ip_blocks
                WHERE revoked_at IS NOT NULL AND revoked_at>?
                """, Long.class, LocalDateTime.now(ZoneOffset.UTC).minusMinutes(20));
        List<Map<String, Object>> blocks = jdbc.query("""
                SELECT id,ip_address,expires_at,duration_type FROM siem_ip_blocks
                WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY id LIMIT 5000
                """, (row, ignored) -> {
                    Map<String,Object> value = new LinkedHashMap<>();
                    value.put("id",row.getString("id"));value.put("ip_address",row.getString("ip_address"));
                    value.put("duration_type",row.getString("duration_type"));
                    LocalDateTime expires=timestamp(row,"expires_at");
                    value.put("expires_at",expires==null?null:expires.atOffset(ZoneOffset.UTC).toString());
                    return value;
                }, LocalDateTime.now(ZoneOffset.UTC));
        List<Map<String, Object>> revoked = jdbc.query("""
                SELECT id,ip_address,revoked_at FROM siem_ip_blocks
                WHERE revoked_at IS NOT NULL AND revoked_at>? ORDER BY revoked_at DESC LIMIT 5000
                """, (row, ignored) -> Map.of(
                    "id", row.getString("id"), "ip_address", row.getString("ip_address"),
                            "revoked_at", timestamp(row, "revoked_at")
                                    .atOffset(ZoneOffset.UTC).toString()),
                LocalDateTime.now(ZoneOffset.UTC).minusMinutes(20));
        if ((activeBlockCount != null && activeBlockCount > 5000)
                || (revokedOverrideCount != null && revokedOverrideCount > 5000)) {
            throw new BadRequestException("Prevention policy exceeds the gateway entry limit.");
        }
        try {
            String policy = mapper.copy().setSerializationInclusion(com.fasterxml.jackson.annotation.JsonInclude.Include.ALWAYS).writeValueAsString(Map.of("schema_version", 2, "signatures", signatures,
                    "blocks", blocks, "revoked_ips", revoked));
            jdbc.update("""
                    INSERT INTO siem_prevention_policies (checksum,policy_json,published_at)
                    VALUES (?,?,?)
                    """, sha256(policy), policy, LocalDateTime.now(ZoneOffset.UTC));
            Long version=jdbc.queryForObject("SELECT MAX(version) FROM siem_prevention_policies",Long.class);
            jdbc.update("UPDATE siem_ip_blocks SET published_policy_version=? WHERE published_policy_version IS NULL AND revoked_at IS NULL",version);
            jdbc.update("UPDATE siem_ip_blocks SET revoke_policy_version=? WHERE revoke_policy_version IS NULL AND revoked_at IS NOT NULL",version);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Cannot encode prevention policy.", exception);
        }
    }


    private static String canonicalManagementIp(String value) {
        if(value==null || !value.matches("[0-9A-Fa-f:.]{2,45}"))throw new IllegalStateException("Management exclusions must be numeric IPs.");
        try{return InetAddress.getByName(value).getHostAddress();}
        catch(UnknownHostException e){throw new IllegalStateException("Invalid management exclusion.");}
    }
    @Transactional
    public Map<String,Object> blocksWithLedger(int page,int size,Authentication authentication) {
        var blocks=ipBlocks(page,size,authentication);
        List<String> ids=blocks.content().stream().map(PreventionDtos.IpBlock::id).toList();
        List<Map<String,Object>> ledger=new ArrayList<>();
        for(String id:ids) ledger.addAll(jdbc.queryForList("SELECT e.*,b.id AS block_id,b.duration_type,b.published_policy_version,b.revoke_policy_version FROM siem_ip_blocks b LEFT JOIN siem_recurrence_episodes e ON e.block_id=b.id WHERE b.id=?",id));
        Map<String,SiemAccountContextService.Window> windows=new LinkedHashMap<>();
        for(var block:blocks.content()) {
            LocalDateTime from=block.startedAt().minusMinutes(30),to=block.startedAt();
            if(block.incidentId()!=null){var incident=incidents.findById(block.incidentId());if(incident.isPresent()){to=incident.get().getLastSeen();from=incident.get().getFirstSeen().minusMinutes(5);if(from.isBefore(to.minusMinutes(30)))from=to.minusMinutes(30);}}
            windows.put(block.id(),new SiemAccountContextService.Window(block.ipAddress(),from,to));
        }
        return Map.of("blocks",blocks,"ledger",ledger,"recurrence_mode","MANUAL","policy",status(authentication),"account_contexts",accountContexts.windows(windows));
    }

    public record RevokeBlock(@jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(max=64) String requestId,
            @jakarta.validation.constraints.NotNull Long expectedVersion,
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(min=10,max=500) String reason,
            @jakarta.validation.constraints.NotBlank String outcome) { }
    @Transactional
    public PreventionDtos.IpBlock revokeBlock(String id,RevokeBlock request,Authentication authentication) {
        String actorId=higherTier(authentication);
        if(request.reason().trim().length()<10 || !Set.of("FALSE_POSITIVE","RISK_ACCEPTED").contains(request.outcome())) throw new BadRequestException("A reason and revocation outcome are required.");
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
        var prior=jdbc.queryForList("SELECT * FROM siem_response_requests WHERE request_id=?",request.requestId());
        if(!prior.isEmpty()) {
            var row=prior.getFirst();
            if(!actorId.equals(row.get("actor_user_id")) || !id.equals(row.get("target_id")) || !request.reason().trim().equals(row.get("reason")) || !request.outcome().equals(row.get("outcome"))) throw new ConflictException("Request ID reused.");
            if(changes!=null)changes.record("IP_BLOCK",id,0);
        return requireBlock(id);
        }
        var block=requireBlock(id);
        if(block.version()!=request.expectedVersion()) throw new ConflictException("Block changed; refresh first.");
        if(block.revokedAt()!=null) throw new ConflictException("Block already revoked.");
        LocalDateTime now=LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update("INSERT INTO siem_response_requests (request_id,actor_user_id,target_id,reason,outcome,created_at) VALUES (?,?,?,?,?,?)",request.requestId(),actorId,id,request.reason().trim(),request.outcome(),now);
        jdbc.update("UPDATE siem_ip_blocks SET revoke_reason=? WHERE id=?",request.reason().trim(),id);
        if("FALSE_POSITIVE".equals(request.outcome())) jdbc.update("UPDATE siem_recurrence_episodes SET invalidated_at=?,invalidated_by_user_id=?,invalidation_reason=? WHERE block_id=? AND invalidated_at IS NULL",now,actorId,request.reason().trim(),id);
        return revokeIpBlock(id,request.expectedVersion(),authentication);
    }

    static LocalDateTime timestamp(ResultSet row, String column) throws SQLException {
        // Security DATETIME columns store UTC clock values, not JDBC instants.
        // getTimestamp applies the connection timezone and can shift TTL/policy expiry.
        return row.getObject(column, LocalDateTime.class);
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 unavailable", exception);
        }
    }

    private String blankToNull(String value){return value==null || value.isBlank()?null:value.trim();}

    private String actor(Authentication authentication) {
        if (authentication == null || !(authentication.getPrincipal() instanceof CurrentUserPrincipal principal)) {
            throw new AccessDeniedException("SOC authentication required.");
        }
        String authority = CurrentUserPrincipal.toAuthority(principal.getUser().getRole());
        if (!Set.of("ROLE_ADMIN", "ROLE_SOC").contains(authority)) {
            throw new AccessDeniedException("SOC role required.");
        }
        return principal.getUser().getId();
    }

    private String higherTier(Authentication authentication) {
        String id = actor(authentication);
        CurrentUserPrincipal principal = (CurrentUserPrincipal) authentication.getPrincipal();
        String authority = CurrentUserPrincipal.toAuthority(principal.getUser().getRole());
        if (!"ROLE_ADMIN".equals(authority) && !"ROLE_SOC".equals(authority)) {
            throw new AccessDeniedException("SOC or Admin required.");
        }
        return id;
    }
}
