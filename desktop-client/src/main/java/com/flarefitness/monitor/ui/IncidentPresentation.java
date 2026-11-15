package com.flarefitness.monitor.ui;

import com.flarefitness.monitor.model.SiemModels;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

/** Concise labels from detector identities and observed fields, never an inferred attack verdict. */
public final class IncidentPresentation {
    private IncidentPresentation() { }

    public static String scenario(SiemModels.Incident incident) { return scenario(incident, Map.of()); }

    public static String scenario(SiemModels.Incident incident, Map<String, SiemModels.ObservedGroup> observed) {
        return scenario(incident, observed, "AVAILABLE");
    }

    public static String scenario(SiemModels.Incident incident, Map<String, SiemModels.ObservedGroup> observed, String sourceStatus) {
        if (!"AVAILABLE".equals(sourceStatus)) observed = Map.of();
        if (incident.classificationReason() != null && incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE"))
            return "Thực hành quy trình SOC";
        String name = switch (incident.ruleId() == null ? "" : incident.ruleId()) {
            case "flare-lab-auth-bruteforce", "AUTH_BRUTE_TARGET" -> "Sign in brute force";
            case "flare-lab-crs-sqli" -> "SQL injection signal";
            case "flare-lab-crs-xss" -> "XSS signal";
            case "flare-lab-crs-traversal" -> "Path traversal signal";
            case "flare-lab-auth-spraying" -> "Password spraying";
            case "flare-lab-auth-distributed" -> "Distributed sign in failures";
            case "flare-lab-sensitive-paths" -> "Sensitive path probes";
            case "flare-lab-authz-denied" -> "Authorization denials";
            case "flare-lab-decoy-access" -> "Decoy endpoint access";
            case "AUTH_PASSWORD_SPRAY" -> "Password spraying";
            case "AUTH_LOGIN_SENSITIVE_CHAIN" -> "Đăng nhập và thao tác nhạy cảm bất thường";
            case "AUTH_SESSION_CONTEXT" -> "Phiên đăng nhập bất thường";
            case "AUTH_OTP_SENSITIVE_ABUSE" -> "Lạm dụng OTP / thao tác nhạy cảm";
            case "AUTH_REVOKED_SESSION_REUSE" -> "Tái sử dụng phiên đã thu hồi";
            case "FLARE_PREVENTION_HTTP_FLOOD", "flare-lab-high-request-rate" -> "HTTP flood";
            case "FLARE_PREVENTION_ENDPOINT_SCAN", "flare-lab-web-scan-404" -> "Endpoint scanning";
            case "flare-lab-scanner-user-agent" -> "Scanner User-Agent";
            case "flare-lab-server-errors" -> "Lỗi máy chủ lặp lại";
            case "flare-lab-high-web-heuristic" -> webSignal(observed);
            case "FLARE_PREVENTION_SIGNATURE" -> signature(incident.title());
            default -> cleanTitle(incident.title());
        };
        if (List.of("SQL injection", "XSS", "Path traversal").contains(name)) {
            var paths = observed.get("url.path");
            if (paths != null && paths.values().size() == 1 && !paths.hasMore()) {
                String path = paths.values().getFirst().value();
                // The label never includes a query string, request payload or an unbounded path.
                if (path != null && path.length() <= 80 && path.matches("/[A-Za-z0-9_./{}:-]*")) name += " in " + path;
            }
        }
        return name;
    }

    private static String webSignal(Map<String, SiemModels.ObservedGroup> observed) {
        var types = observed.get("flare.detection.type");
        if (types == null || types.hasMore() || types.values().size() != 1) return "Dấu hiệu SQL injection / XSS / traversal";
        return switch (types.values().getFirst().value()) {
            case "sql_injection_signal" -> "SQL injection";
            case "xss_signal" -> "XSS";
            case "path_traversal_signal" -> "Path traversal";
            default -> "Dấu hiệu tấn công web";
        };
    }

    private static String signature(String title) {
        return switch (title == null ? "" : title) {
            case "Confirmed SQLi attack signature blocked" -> "SQL injection";
            case "Confirmed XSS attack signature blocked" -> "XSS";
            case "Confirmed path traversal signature blocked" -> "Path traversal";
            default -> "Khớp signature tấn công";
        };
    }

    private static String cleanTitle(String title) {
        if (title == null || title.isBlank()) return "Tình huống cần điều tra";
        return title.replaceFirst("^Flare Lab:\\s*", "").replaceAll("[\\r\\n\\t]+", " ").trim();
    }

    public static String assignee(SiemModels.Incident incident) {
        if (incident.assigneeUserId() == null || incident.assigneeUserId().isBlank()) return "Chưa có người nhận";
        var analyst = incident.assignedAnalyst();
        if (analyst == null || analyst.name() == null || analyst.name().isBlank()) return "Chưa rõ tên người nhận";
        return analyst.name() + (analyst.role() == null || analyst.role().isBlank() ? "" : "-" + analyst.role());
    }

    public static String occurredAt(SiemModels.Incident incident) {
        return occurredAt(incident, null);
    }

    public static String occurredAt(SiemModels.Incident incident, java.time.LocalDateTime firstObservedAt) {
        return SocFormat.time(firstObservedAt==null?incident.firstSeen():firstObservedAt);
    }
    public static String times(SiemModels.Incident incident) {
        return "Mới: " + SocFormat.time(incident.lastSeen()) + "\nĐầu: " + SocFormat.time(incident.firstSeen());
    }
    public static String assignment(SiemModels.Incident incident) {
        return assignee(incident) + (incident.assigneeUserId()==null ? "" : "\nNhận: " + SocFormat.time(incident.assignedAt()));
    }
    public static String accountContext(SiemModels.AccountContext context) {
        if(context==null)return "Chưa xác định từ log";
        if("GUEST".equals(context.sourceStatus()))return "Chưa đăng nhập";
        if(context.accounts()==null||context.accounts().isEmpty())return "NO_AUTHENTICATED_EVENT".equals(context.sourceStatus())?"Chưa ghi nhận đăng nhập":"Chưa xác định từ log";
        return context.accounts().stream().map(SiemModels.AccountIdentity::username).collect(java.util.stream.Collectors.joining(", "))
                +(context.hasMore()?" …":"");
    }
    public static String target(SiemModels.TargetContext target) {
        if(target==null)return "Đang tải…";
        if(target.displayName()!=null && target.displayName().matches("(?i)[a-z0-9-]+(?:\\.[a-z0-9-]+)+") && !target.displayName().matches("[0-9.]+"))return target.displayName();
        if(target.addresses()!=null)for(String address:target.addresses())
            if(address.matches("(?i)[a-z0-9-]+(?:\\.[a-z0-9-]+)+") && !address.matches("[0-9.]+"))return address;
        return "Chưa xác định tên miền";
    }
    public static String targetDetails(SiemModels.TargetContext target) {
        if(target==null)return "Đang tải đích / server…";
        String source=switch(target.provenance()==null?"":target.provenance()) {
            case "DIRECT" -> "log trực tiếp"; case "RELATED" -> "log liên quan";
            case "CONFIGURED" -> "cấu hình dịch vụ"; default -> "chưa có địa chỉ quan sát";
        };
        return (target.displayName()==null?"Chưa xác định dịch vụ":target.displayName())
                + "\n" + (target.addresses()==null||target.addresses().isEmpty()?"—":String.join(", ",target.addresses()))
                + " ("+source+")";
    }
}
