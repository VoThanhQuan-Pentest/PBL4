package com.flarefitness.monitor.demo;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.util.Map;

class BrowserDemoRunnerTest {
    @Test
    void onlyBrowserDisplayAndCacheEnvironmentCrossesTheProcessBoundary() {
        var environment =
                BrowserDemoRunner.browserEnvironment(
                        Map.of(
                                "HOME",
                                "/private/home",
                                "DISPLAY",
                                ":99",
                                "AWS_SECRET_ACCESS_KEY",
                                "SECRET_SENTINEL",
                                "SOC_TOKEN",
                                "SECRET_SENTINEL",
                                "SSLKEYLOGFILE",
                                "/private/keylog"));
        assertEquals(Map.of("HOME", "/private/home", "DISPLAY", ":99"), environment);
        assertFalse(environment.containsKey("SOC_TOKEN"));
    }
}
