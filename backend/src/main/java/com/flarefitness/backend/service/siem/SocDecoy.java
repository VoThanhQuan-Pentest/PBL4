package com.flarefitness.backend.service.siem;

import java.util.Arrays;

/** Fixed public routes selected by the server, not supplied as URLs by validation callers. */
public enum SocDecoy {
    ADMIN_BACKUP("/api/demo/decoy-admin-backup"),
    SERVER_CONFIG("/api/demo/decoy-server-config"),
    INTERNAL_EXPORT("/api/demo/decoy-internal-export");

    private final String path;

    SocDecoy(String path) {
        this.path = path;
    }

    public static String[] paths() {
        return Arrays.stream(values()).map(value -> value.path).toArray(String[]::new);
    }

    public static SocDecoy at(String path) {
        for (var decoy : values()) if (decoy.path.equals(path)) return decoy;
        return null;
    }

    public static String storedId(Object id) {
        return id == null ? ADMIN_BACKUP.name() : valueOf(id.toString()).name();
    }
}
