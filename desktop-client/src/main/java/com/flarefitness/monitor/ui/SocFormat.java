package com.flarefitness.monitor.ui;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.text.NumberFormat;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/** Display only: API timestamps remain UTC and raw evidence remains unchanged. */
public final class SocFormat {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss");
    private SocFormat() { }
    public static String time(LocalDateTime utc) {
        return utc == null ? "—" : TIME.format(utc.atOffset(ZoneOffset.UTC).atZoneSameInstant(ZoneId.of("Asia/Ho_Chi_Minh")));
    }
    public static String count(long number) { return NumberFormat.getIntegerInstance(Locale.forLanguageTag("vi-VN")).format(number); }
    public static String coordinate(Double value, boolean latitude) {
        return value == null ? "—" : !Double.isFinite(value) || Math.abs(value) > (latitude ? 90 : 180)
                ? "Không hợp lệ" : String.format(Locale.ROOT, "%.4f", value);
    }
    public static String label(String value) {
        if (value == null || value.isBlank()) return "—";
        return switch(value) {
            case "URGENT" -> "Khẩn cấp"; case "HIGH" -> "Cao"; case "MEDIUM" -> "Trung bình"; case "LOW" -> "Thấp";
            case "NEW" -> "Mới"; case "IN_PROGRESS" -> "Đang xử lý"; case "CLOSED" -> "Đã đóng";
            case "ELASTIC" -> "Cảnh báo ELK"; case "PREVENTION" -> "Gateway"; case "CORRELATION" -> "Tương quan sự kiện";
            case "MANUAL" -> "Thủ công"; case "SIGNATURE" -> "Signature"; case "SCAN" -> "Quét đường dẫn";
            case "HTTP_FLOOD" -> "Lưu lượng HTTP cao"; case "APPLIED" -> "Đã áp dụng"; case "PENDING" -> "Chờ áp dụng";
            case "RELEASED" -> "Đã gỡ"; case "PENDING_RELEASE" -> "Chờ gỡ"; case "EXPIRED" -> "Hết hạn";
            case "FAILED" -> "Lỗi"; case "OFFLINE" -> "Mất kết nối"; case "UNKNOWN" -> "Chưa rõ";
            case "private" -> "Nội bộ"; case "loopback" -> "Loopback"; case "test_net" -> "IP tài liệu/test";
            case "reserved" -> "Dành riêng"; case "link_local" -> "Liên kết cục bộ";
            case "FRESH" -> "Còn mới"; case "STALE" -> "Cũ"; case "UNAVAILABLE" -> "Không khả dụng";
            case "REAL" -> "Dữ liệu nhà cung cấp"; case "DEMO_ONLY" -> "Dữ liệu demo";
            default -> value.replaceAll("[\\r\\n\\t]", " ");
        };
    }
    public static String scopes(Map<String,Long> values) {
        if (values == null || values.isEmpty()) return "Không có IP thuộc phạm vi đặc biệt";
        return values.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .map(row -> label(row.getKey()) + ": " + count(row.getValue())).collect(Collectors.joining(" · "));
    }
}
