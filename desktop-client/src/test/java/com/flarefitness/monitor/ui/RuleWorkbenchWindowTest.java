package com.flarefitness.monitor.ui;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class RuleWorkbenchWindowTest {
    @Test
    void convertsHoursToMinutesAndRequiresExplicitInputForUnsupportedWindows() {
        assertEquals("2", RuleWorkbenchPane.windowMinutes("now-2m"));
        assertEquals("60", RuleWorkbenchPane.windowMinutes("now-1h"));
        assertEquals("", RuleWorkbenchPane.windowMinutes("now-2h"));
        assertEquals("", RuleWorkbenchPane.windowMinutes("now-30s"));
        assertEquals("", RuleWorkbenchPane.windowMinutes("now-0m"));
    }
}
