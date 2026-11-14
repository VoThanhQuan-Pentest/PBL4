package com.flarefitness.monitor.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.flarefitness.monitor.FlareSecurityApp;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.model.SiemModels;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class IncidentSignalContextTest {
    private static final LocalDateTime AT = LocalDateTime.of(2026, 10, 1, 12, 0);

    @BeforeAll static void toolkit() {
        assumeTrue(System.getenv("DISPLAY") != null, "Run with xvfb-run for JavaFX node verification.");
        try { Platform.startup(() -> Platform.setImplicitExit(false)); }
        catch (IllegalStateException alreadyRunning) { Platform.setImplicitExit(false); }
    }

    @Test void incidentDetailShowsDirectAuthenticationEventsAndSingleSocActions() throws Exception {
        onFx(() -> {
            var event = new SiemModels.SecurityEventEvidence("event-1", AT, "AUTH", "LOGIN", "FAILURE",
                    "203.0.113.20", "auth", 401, "Other", "trace-1", null);
            VBox root = render(event);
            Stage stage = stage(root);
            try {
                assertTrue(root.lookupAll(".label").stream().filter(Label.class::isInstance)
                        .map(Label.class::cast).map(Label::getText)
                        .anyMatch(text -> text.contains("AUTH / LOGIN · FAILURE")
                                && text.contains("HTTP 401") && text.contains("trace-1")));
                List<String> actions = root.lookupAll(".button").stream().filter(Button.class::isInstance)
                        .map(Button.class::cast).map(Button::getText).toList();
                assertTrue(actions.contains("Bỏ nhận ca"));
                assertTrue(actions.contains("Thu hồi toàn bộ phiên"));
                assertTrue(actions.contains("Xác nhận"));
                assertFalse(actions.stream().anyMatch(text -> text.contains("Level") || text.contains("Escalate")));
            } finally { stage.close(); }
        });
    }

    @SuppressWarnings("unchecked")
    private static VBox render(SiemModels.SecurityEventEvidence event) throws Exception {
        var controller = new DashboardController();
        var api = new SiemApiClient("http://127.0.0.1:8089") {
            @Override public java.util.concurrent.CompletableFuture<SiemModels.InvestigationSummary> investigationSummary(String id) {
                return java.util.concurrent.CompletableFuture.completedFuture(new SiemModels.InvestigationSummary(
                        IncidentSignalContextTest.incident(), Map.of(), Map.of(), "NO_DETECTION_LOG", AT, AT, List.of(), AT));
            }
            @Override public java.util.concurrent.CompletableFuture<SiemModels.TimelinePage> incidentTimeline(
                    String id, String types, boolean related, String cursor,
                    LocalDateTime from, LocalDateTime to) {
                return java.util.concurrent.CompletableFuture.completedFuture(
                        new SiemModels.TimelinePage(List.of(), null, "NO_DETECTION_LOG", AT));
            }
            @Override public java.util.concurrent.CompletableFuture<SiemModels.EvidencePage> incidentEvidence(String id, String cursor) {
                return java.util.concurrent.CompletableFuture.completedFuture(
                        new SiemModels.EvidencePage(List.of(), null, "NO_DETECTION_LOG"));
            }
            @Override public java.util.concurrent.CompletableFuture<List<SiemModels.ContainmentAction>> containment(String id) {
                return java.util.concurrent.CompletableFuture.completedFuture(List.of());
            }
            @Override public java.util.concurrent.CompletableFuture<List<SiemModels.IpIntelligence>> incidentIpIntelligence(String id) {
                return java.util.concurrent.CompletableFuture.completedFuture(List.of());
            }
        };
        Field apiField = DashboardController.class.getDeclaredField("api"); apiField.setAccessible(true); apiField.set(controller, api);
        Field userField = DashboardController.class.getDeclaredField("signedInUser"); userField.setAccessible(true);
        userField.set(controller, new SiemModels.User("soc-1", "soc", "SOC", "SOC operator", null, null));
        var incident = incident();
        Class<?> bundleType = Class.forName(DashboardController.class.getName() + "$IncidentBundle");
        Constructor<?> constructor = bundleType.getDeclaredConstructors()[0]; constructor.setAccessible(true);
        Object bundle = constructor.newInstance(new SiemModels.IncidentDetail(incident, List.of()),
                List.of(), List.of(), List.of(), List.of(event), 1L, List.of());
        Method method = DashboardController.class.getDeclaredMethod("incidentDetailNodes", bundleType); method.setAccessible(true);
        return new VBox(12, ((List<Node>) method.invoke(controller, bundle)).toArray(Node[]::new));
    }

    private static SiemModels.Incident incident() {
        return new SiemModels.Incident("case-1", "Authentication investigation", "flare", "AUTH_LOGIN_SENSITIVE_CHAIN",
                "203.0.113.20", AT, "HIGH", 95, "HIGH", "INVESTIGATE", "Direct authentication evidence",
                false, "IN_PROGRESS", "UNREVIEWED", "soc-1", false, 1, 1, AT, AT, AT, 0,
                "CORRELATION", "customer-1", "SECURITY_DETECTION", new SiemModels.AssignedAnalyst("SOC operator", "SOC"));
    }

    private static Stage stage(VBox root) {
        Stage stage = new Stage(); Scene scene = new Scene(root, 1200, 1000);
        scene.getStylesheets().add(FlareSecurityApp.class.getResource("/css/siem.css").toExternalForm());
        stage.setScene(scene); stage.show(); root.applyCss(); root.layout();
        root.lookupAll(".titled-pane").forEach(node -> ((javafx.scene.control.TitledPane) node).setExpanded(true));
        root.applyCss(); root.layout(); return stage;
    }

    private static void onFx(FxAction action) throws Exception {
        CountDownLatch done = new CountDownLatch(1); AtomicReference<Throwable> error = new AtomicReference<>();
        Platform.runLater(() -> { try { action.run(); } catch (Throwable problem) { error.set(problem); } finally { done.countDown(); } });
        assertTrue(done.await(15, TimeUnit.SECONDS), "JavaFX rendering timed out");
        if (error.get() != null) throw new AssertionError("JavaFX rendering failed", error.get());
    }

    @FunctionalInterface private interface FxAction { void run() throws Exception; }
}
