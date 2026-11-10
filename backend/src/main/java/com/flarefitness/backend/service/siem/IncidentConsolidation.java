package com.flarefitness.backend.service.siem;

/** Read-only event identity normalization. No inference from IP or time proximity. */
public final class IncidentConsolidation {
    private IncidentConsolidation() { }

    public static String referenceKey(String index,String id) {
        if(SiemEvidenceService.allowedIndex(index)) {
            if(index.contains("logs-nginx.access-lab")&&id.matches("[a-f0-9]{32}"))return "nginx-request:"+id;
            if(index.contains("logs-flare.security-lab"))return "event:"+id;
        }
        return "elk:"+index+"\n"+id;
    }

    static String referenceSql(String index,String id) {
        String nginx="("+index+"='logs-nginx.access-lab' OR "+index+" REGEXP '^[.]ds-logs-nginx[.]access-lab-[0-9]{4}[.][0-9]{2}[.][0-9]{2}-[0-9]{6}$')";
        String security="("+index+"='logs-flare.security-lab' OR "+index+" REGEXP '^[.]ds-logs-flare[.]security-lab-[0-9]{4}[.][0-9]{2}[.][0-9]{2}-[0-9]{6}$')";
        return "CASE WHEN "+nginx+" AND REGEXP_LIKE("+id+",'^[a-f0-9]{32}$','c') THEN CONCAT('nginx-request:',"+id+") "
                +"WHEN "+security+" THEN CONCAT('event:',"+id+") ELSE CONCAT('elk:',"+index+",CHAR(10),"+id+") END";
    }

    /** All inputs are existing V42 tables; this fragment only defines SELECT CTEs. */
    static String evidenceCtes() {
        return """
            ,rule_events AS (
                SELECT f.incident_id,e.event_id FROM siem_auth_findings f
                JOIN siem_auth_finding_events e ON e.finding_id=f.id
                JOIN visible v ON v.id=f.incident_id AND v.channel IN ('ELK','ELK_AI_SHADOW')
                UNION
                SELECT r.incident_id,s.source_event_id FROM siem_recurrence_episodes r
                JOIN siem_signature_requests s ON s.episode_id=r.id
                JOIN visible v ON v.id=r.incident_id AND v.channel IN ('ELK','ELK_AI_SHADOW')
                WHERE s.source_event_id IS NOT NULL
            ),model_events AS (
                SELECT d.incident_id,a.observed_attempt_id AS event_id FROM siem_postlogin_decisions d
                JOIN sensitive_action_confirmations a ON a.id=d.challenge_id
                JOIN visible v ON v.id=d.incident_id AND v.channel='AI'
                WHERE d.raw_score IS NOT NULL AND d.outcome<>'PENDING' AND a.observed_attempt_id IS NOT NULL
            ),known_events AS (
                SELECT incident_id,event_id FROM rule_events
                UNION SELECT incident_id,event_id FROM model_events
            ),document_refs AS (
                SELECT e.incident_id,
            """+referenceSql("e.elastic_index","e.elastic_id")+"""
                 AS evidence_key FROM siem_evidence_refs e
                JOIN visible v ON v.id=e.incident_id AND v.channel IN ('ELK','ELK_AI_SHADOW')
                UNION SELECT e.incident_id,
            """+referenceSql("e.elastic_index","e.elastic_alert_id")+"""
                 FROM siem_alert_refs e
                JOIN visible v ON v.id=e.incident_id AND v.channel IN ('ELK','ELK_AI_SHADOW')
            ),direct_refs AS (
                SELECT incident_id,evidence_key FROM document_refs
                UNION SELECT incident_id,CONCAT('event:',event_id) FROM known_events
                UNION SELECT k.incident_id,CONCAT('nginx-request:',e.trace_id) FROM known_events k
                JOIN siem_security_events e ON e.id=k.event_id
                WHERE REGEXP_LIKE(e.trace_id,'^[a-f0-9]{32}$','c')
            ),ref_counts AS (
                SELECT incident_id,COUNT(*) AS evidence_count FROM direct_refs GROUP BY incident_id
            )
            """;
    }
}
