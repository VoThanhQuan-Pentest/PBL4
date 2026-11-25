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
        String id = incident.ruleId() == null ? "" : incident.ruleId();
        String name = id.startsWith("flare-lab-") && !"flare-lab-high-web-heuristic".equals(id)
                ? ruleName(id) : switch (id) {
            case "AUTH_BRUTE_TARGET" -> "Sign in brute force";
            case "AUTH_PASSWORD_SPRAY" -> "Password spraying";
            case "AUTH_LOGIN_SENSITIVE_CHAIN" -> "Đăng nhập và thao tác nhạy cảm bất thường";
            case "AUTH_SESSION_CONTEXT" -> "Phiên đăng nhập bất thường";
            case "AUTH_OTP_SENSITIVE_ABUSE" -> "Lạm dụng OTP / thao tác nhạy cảm";
            case "AUTH_REVOKED_SESSION_REUSE" -> "Tái sử dụng phiên đã thu hồi";
            case "FLARE_PREVENTION_HTTP_FLOOD" -> "HTTP flood";
            case "FLARE_PREVENTION_ENDPOINT_SCAN" -> "Endpoint scanning";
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

    public static String ruleName(String id) {
        if (id == null || id.isBlank() || "—".equals(id)) return "—";
        return switch (id) {
            case "flare-lab-high-request-rate" -> "High Request Rate";
            case "flare-lab-web-scan-404" -> "Endpoint Scanning";
            case "flare-lab-auth-bruteforce" -> "Login Brute Force";
            case "flare-lab-auth-spraying" -> "Password Spraying";
            case "flare-lab-auth-distributed" -> "Distributed Login Failures";
            case "flare-lab-crs-sqli" -> "SQL Injection";
            case "flare-lab-crs-xss" -> "Cross-Site Scripting";
            case "flare-lab-crs-traversal" -> "Path Traversal";
            case "flare-lab-sensitive-paths" -> "Sensitive Path Access";
            case "flare-lab-authz-denied" -> "Authorization Denials";
            case "flare-lab-server-errors" -> "Repeated Server Errors";
            case "flare-lab-scanner-user-agent" -> "Scanner User-Agent";
            case "flare-lab-decoy-access" -> "Decoy Endpoint Access";
            case "flare-lab-high-web-heuristic" -> "Legacy Web Detection";
            default -> {
                String label = id.replaceFirst("(?i)^flare-(?:lab|prevention)[-_]", "");
                yield java.util.Arrays.stream(label.split("[_-]+"))
                        .filter(word -> !word.isBlank())
                        .map(word -> word.length() <= 3 && word.equals(word.toUpperCase(java.util.Locale.ROOT))
                                ? word : Character.toUpperCase(word.charAt(0)) + word.substring(1).toLowerCase(java.util.Locale.ROOT))
                        .collect(java.util.stream.Collectors.joining(" "));
            }
        };
    }

    public static String displayCode(SiemModels.Incident incident) {
        String code = incident.displayCode();
        return code == null || code.isBlank() ? shortId(incident.id()) : code;
    }

    public static String ruleDescription(String id) {
        return switch (id == null ? "" : id) {
            case "flare-lab-high-request-rate" -> "Nhiều yêu cầu trong thời gian ngắn";
            case "flare-lab-web-scan-404" -> "Quét các endpoint";
            case "flare-lab-auth-bruteforce" -> "Thử đăng nhập sai nhiều lần vào một tài khoản";
            case "flare-lab-auth-spraying" -> "Thử đăng nhập vào nhiều tài khoản từ một IP";
            case "flare-lab-auth-distributed" -> "Nhiều IP đăng nhập sai vào cùng một tài khoản";
            case "flare-lab-crs-sqli" -> "Phát hiện dấu hiệu chèn lệnh SQL";
            case "flare-lab-crs-xss" -> "Phát hiện dấu hiệu chèn mã vào trang web";
            case "flare-lab-crs-traversal" -> "Phát hiện dấu hiệu truy cập ngoài thư mục cho phép";
            case "flare-lab-sensitive-paths" -> "Yêu cầu đến các đường dẫn nhạy cảm";
            case "flare-lab-authz-denied" -> "Tài khoản bị từ chối quyền nhiều lần";
            case "flare-lab-server-errors" -> "Máy chủ trả lỗi 5xx nhiều lần";
            case "flare-lab-scanner-user-agent" -> "Nhận diện tên trình khách của công cụ quét";
            case "flare-lab-decoy-access" -> "Có yêu cầu đến endpoint mồi";
            default -> "—";
        };
    }

    public static String shortId(String id) {
        if (id == null || id.isBlank() || "—".equals(id)) return "—";
        String prefix = "siem-incident-";
        if (!id.startsWith(prefix)) return id;
        String value = id.substring(prefix.length());
        if (!value.matches("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")) return id;
        return "INC-" + value.substring(0, 13).toUpperCase(java.util.Locale.ROOT);
    }

    public static String sourceName(String origin) {
        return switch (origin == null ? "" : origin) {
            case "ELASTIC" -> "Cảnh báo ELK";
            case "PREVENTION" -> "Gateway";
            case "CORRELATION" -> "Tương quan sự kiện";
            case "MANUAL" -> "Tạo thủ công";
            default -> "Chưa xác định";
        };
    }

    public static String processingStatus(SiemModels.Incident incident) {
        return switch (incident.status() == null ? "" : incident.status()) {
            case "NEW" -> "Chưa xử lý";
            case "IN_PROGRESS" -> "Đang xử lý";
            case "CLOSED" -> "Đã xử lý";
            default -> SocFormat.label(incident.status());
        };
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
