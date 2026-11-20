package com.flarefitness.monitor.demo;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Map;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Only browser commands cross stdin; the SOC client's cookies stay in its own HTTP client. */
public final class BrowserDemoRunner implements AutoCloseable {
    private final ObjectMapper json = new ObjectMapper();
    private final Process process;
    private final Writer input;
    private volatile boolean closed;

    public BrowserDemoRunner(
            Path script, Path credentials, String scenario, String decoyId, Consumer<JsonNode> received)
            throws IOException {
        if (!script.isAbsolute() || !Files.isRegularFile(script, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Browser runner is not installed.");
        var builder =
                new ProcessBuilder("/usr/bin/node", "--max-old-space-size=256", script.toString());
        builder.environment().clear();
        builder.environment().putAll(browserEnvironment(System.getenv()));
        process = builder.redirectError(ProcessBuilder.Redirect.DISCARD).start();
        input = new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8);
        Thread.ofVirtual()
                .name("soc-browser-ipc")
                .start(
                        () -> {
                            try (var reader =
                                    new InputStreamReader(
                                            process.getInputStream(), StandardCharsets.UTF_8)) {
                                StringBuilder line = new StringBuilder();
                                int value;
                                while ((value = reader.read()) != -1) {
                                    if (value == '\n') {
                                        received.accept(json.readTree(line.toString()));
                                        line.setLength(0);
                                    } else {
                                        if (line.length() >= 8192)
                                            throw new IOException("Browser IPC budget exceeded.");
                                        line.append((char) value);
                                    }
                                }
                            } catch (Exception unavailable) {
                                /* Parent receives a fixed exit code below. */
                            } finally {
                                if (!closed) {
                                    var failure = json.createObjectNode();
                                    failure.put("type", "stopped");
                                    failure.put("code", "RUNNER_EXITED");
                                    received.accept(failure);
                                    close();
                                }
                            }
                        });
        send(
                Map.of(
                        "type",
                        "init",
                        "credential_file",
                        credentials.toAbsolutePath().toString(),
                        "scenario",
                        scenario,
                        "decoy_id", decoyId == null ? ("AUTO_IP_BLOCK".equals(scenario) ? "" : "ADMIN_BACKUP") : decoyId));
    }

    static Map<String, String> browserEnvironment(Map<String, String> source) {
        var result = new java.util.LinkedHashMap<String, String>();
        for (String key :
                java.util.List.of(
                        "HOME",
                        "USER",
                        "LOGNAME",
                        "PATH",
                        "DISPLAY",
                        "XAUTHORITY",
                        "XDG_RUNTIME_DIR",
                        "XDG_CACHE_HOME",
                        "DBUS_SESSION_BUS_ADDRESS",
                        "LANG",
                        "LC_ALL")) if (source.containsKey(key)) result.put(key, source.get(key));
        return Map.copyOf(result);
    }

    public synchronized void send(Object command) throws IOException {
        if (closed) throw new IOException("Browser runner is closed.");
        input.write(json.writeValueAsString(command));
        input.write('\n');
        input.flush();
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        try {
            input.write("{\"type\":\"stop\"}\n");
            input.flush();
            input.close();
        } catch (IOException ignored) {
        }
        Thread.ofVirtual()
                .name("soc-browser-cleanup")
                .start(
                        () -> {
                            try {
                                if (!process.waitFor(5, TimeUnit.SECONDS)) {
                                    var children = process.descendants().toList();
                                    children.forEach(ProcessHandle::destroy);
                                    process.destroy();
                                    if (!process.waitFor(2, TimeUnit.SECONDS)) {
                                        children.forEach(ProcessHandle::destroyForcibly);
                                        process.destroyForcibly();
                                    }
                                }
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt();
                                process.destroy();
                            }
                        });
    }
}
