package com.flarefitness.monitor.state;

import java.nio.file.*;
import java.time.Duration;
import java.util.concurrent.*;

public final class ConnectionDiagnostics {
    private ConnectionDiagnostics() {}

    /** Explicit user diagnostic only; the launcher contains the allowlisted command set. */
    public static CompletableFuture<String> inspect() {
        return CompletableFuture.supplyAsync(
                () -> {
                    String configured = System.getenv("FLARE_SOC_CONNECTION_HELPER");
                    Path helper =
                            configured == null
                                    ? Path.of(
                                            System.getProperty("user.home"),
                                            ".local",
                                            "bin",
                                            "flare-soc-connection")
                                    : Path.of(configured);
                    if (!helper.isAbsolute()
                            || !Files.isRegularFile(helper)
                            || !Files.isExecutable(helper))
                        return "Không có helper chẩn đoán. Kiểm tra tunnel SSM; nếu AWS hết hạn,"
                                   + " chạy aws login --profile flare-signin rồi mở lại launcher.";
                    Process process = null;
                    try {
                        process =
                                new ProcessBuilder(helper.toString(), "--diagnose")
                                        .redirectErrorStream(true)
                                        .start();
                        if (!process.waitFor(
                                Duration.ofSeconds(12).toMillis(), TimeUnit.MILLISECONDS)) {
                            process.destroyForcibly();
                            return "Chẩn đoán kết nối quá thời gian. Kiểm tra mạng và phiên AWS.";
                        }
                        String result =
                                new String(
                                                process.getInputStream().readNBytes(2048),
                                                java.nio.charset.StandardCharsets.UTF_8)
                                        .trim();
                        return switch (result) {
                            case "READY" -> "Kênh SOC hoạt động; có thể Refresh dữ liệu.";
                            case "AWS_AUTH_EXPIRED" ->
                                    "Phiên AWS hết hạn. Chạy aws login --profile flare-signin rồi"
                                        + " mở lại launcher.";
                            case "TUNNEL_DOWN" ->
                                    "Đường hầm SSM chưa sẵn sàng; mở lại launcher sau khi kiểm tra"
                                        + " EC2 và quyền AWS.";
                            default ->
                                    "Không xác định được kênh SOC. Kiểm tra mạng, EC2 và quyền"
                                        + " AWS.";
                        };
                    } catch (Exception e) {
                        return "Không thực hiện được chẩn đoán kết nối.";
                    } finally {
                        if (process != null && process.isAlive()) process.destroyForcibly();
                    }
                });
    }
}
