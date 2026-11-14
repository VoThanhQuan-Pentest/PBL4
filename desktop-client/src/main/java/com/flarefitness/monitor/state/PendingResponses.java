package com.flarefitness.monitor.state;

import com.fasterxml.jackson.databind.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.*;

/**
 * Only opaque request IDs and payload hashes are retained; no cookies, credentials, notes or
 * account names.
 */
public final class PendingResponses {
    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, String> pending = new LinkedHashMap<>();
    private Path file;

    public synchronized void scope(String origin, String actor) {
        pending.clear();
        String name = sha(origin + "|" + actor);
        file =
                Path.of(
                        System.getProperty("user.home"),
                        ".local",
                        "state",
                        "flare-soc",
                        "pending-" + name + ".json");
        if (Files.exists(file))
            try {
                if (Files.isSymbolicLink(file) || Files.size(file) > 65536)
                    throw new IllegalStateException("Invalid pending operation store.");
                var node = json.readTree(Files.readString(file));
                node.fields()
                        .forEachRemaining(
                                e -> {
                                    if (e.getKey().matches("[a-f0-9]{64}")
                                            && e.getValue().asText().matches("[A-Za-z0-9_-]{8,64}"))
                                        pending.put(e.getKey(), e.getValue().asText());
                                });
            } catch (java.io.IOException e) {
                throw new IllegalStateException("Cannot read pending operation metadata.", e);
            }
    }

    public synchronized String key(String path, JsonNode payload) {
        var copy = payload.deepCopy();
        if (copy instanceof com.fasterxml.jackson.databind.node.ObjectNode object)
            object.remove(java.util.List.of("request_id", "expected_version"));
        return sha(path + "|" + canonical(copy));
    }

    private String canonical(JsonNode n) {
        try {
            return json.writeValueAsString(ordered(n));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private Object ordered(JsonNode n) {
        if (n.isObject()) {
            var m = new TreeMap<String, Object>();
            n.fields().forEachRemaining(e -> m.put(e.getKey(), ordered(e.getValue())));
            return m;
        }
        if (n.isArray()) {
            var a = new ArrayList<Object>();
            n.forEach(v -> a.add(ordered(v)));
            return a;
        }
        return json.convertValue(n, Object.class);
    }

    public synchronized String begin(String key) {
        if (!pending.containsKey(key)) {
            if (pending.size() >= 128)
                throw new IllegalStateException(
                        "Resolve pending responses before starting more operations.");
            pending.put(key, UUID.randomUUID().toString());
            save();
        }
        return pending.get(key);
    }

    public synchronized void complete(String key) {
        complete(key, pending.get(key));
    }

    public synchronized void complete(String key, String requestId) {
        if (requestId != null && pending.remove(key, requestId)) save();
    }

    public synchronized void acknowledge(String id) {
        pending.entrySet().removeIf(e -> id.equals(e.getValue()));
        save();
    }

    public synchronized List<String> ids() {
        return List.copyOf(pending.values());
    }

    private void save() {
        if (file == null) return;
        try {
            Files.createDirectories(file.getParent());
            Files.setPosixFilePermissions(
                    file.getParent(), PosixFilePermissions.fromString("rwx------"));
            if (Files.isSymbolicLink(file))
                throw new IllegalStateException("Invalid pending operation store.");
            var temporary = Files.createTempFile(file.getParent(), "pending-", ".tmp");
            try {
                Files.setPosixFilePermissions(
                        temporary, PosixFilePermissions.fromString("rw-------"));
                Files.writeString(temporary, json.writeValueAsString(pending));
                Files.move(
                        temporary,
                        file,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(temporary);
            }
        } catch (java.io.IOException e) {
            throw new IllegalStateException(
                    "Cannot persist response metadata; verify operation status before retrying.",
                    e);
        }
    }

    private static String sha(String text) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
