package com.flarefitness.monitor.state;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.*;

class PendingResponsesTest {
    @TempDir Path home;

    @Test
    void retainsOnlyOpaqueMetadataAndReusesRequestAcrossRestartWithinOneActor() throws Exception {
        String previous = System.getProperty("user.home");
        try {
            System.setProperty("user.home", home.toString());
            var json = new ObjectMapper();
            var state = new PendingResponses();
            state.scope("https://localhost", "actor-a");
            var payload =
                    json.readTree(
                            "{\"reason\":\"private investigation"
                                    + " note\",\"request_id\":\"old-id\",\"expected_version\":2}");
            String key = state.key("/respond", payload), id = state.begin(key);
            assertEquals(
                    key,
                    state.key(
                            "/respond",
                            json.readTree(
                                    "{\"expected_version\":3,\"request_id\":\"new-id\",\"reason\":\"private"
                                        + " investigation note\"}")));
            assertEquals(id, state.begin(key));
            var restarted = new PendingResponses();
            restarted.scope("https://localhost", "actor-a");
            assertEquals(id, restarted.begin(key));
            try (var files = Files.list(home.resolve(".local/state/flare-soc"))) {
                var file = files.findFirst().orElseThrow();
                assertFalse(Files.readString(file).contains("private investigation"));
                assertFalse(Files.readString(file).contains("actor-a"));
                assertEquals(
                        "rw-------",
                        java.nio.file.attribute.PosixFilePermissions.toString(
                                Files.getPosixFilePermissions(file)));
            }
            restarted.scope("https://localhost", "actor-b");
            assertTrue(restarted.ids().isEmpty());
            String otherId = restarted.begin(key);
            assertNotEquals(id, otherId);
            restarted.complete(key, id);
            assertEquals(java.util.List.of(otherId), restarted.ids());
            state.complete(key);
            var cleared = new PendingResponses();
            cleared.scope("https://localhost", "actor-a");
            assertTrue(cleared.ids().isEmpty());
        } finally {
            System.setProperty("user.home", previous);
        }
    }

    @Test
    void capsUnresolvedOperationsRatherThanEvictingUnknownWrites() {
        var state = new PendingResponses();
        for (int i = 0; i < 128; i++) state.begin("key-" + i);
        assertThrows(IllegalStateException.class, () -> state.begin("overflow"));
        assertEquals(128, state.ids().size());
    }
}
