package com.flarefitness.monitor;

import static org.junit.jupiter.api.Assertions.*;

import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.ui.RuleWorkbenchPane;
import com.sun.net.httpserver.HttpServer;

import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.BorderPane;
import javafx.stage.Stage;

import org.junit.jupiter.api.*;

import java.net.InetSocketAddress;
import java.nio.file.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

class V2PanesLayoutTest {
    void fx(Runnable action) throws Exception {
        var done = new CountDownLatch(1);
        var error = new AtomicReference<Throwable>();
        Platform.runLater(
                () -> {
                    try {
                        action.run();
                    } catch (Throwable e) {
                        error.set(e);
                    } finally {
                        done.countDown();
                    }
                });
        assertTrue(done.await(15, TimeUnit.SECONDS));
        if (error.get() != null) throw new AssertionError(error.get());
    }

    @Test
    void workbenchFitsBothLinuxDesktopSizesWithoutHorizontalPageOverflow() throws Exception {
        Assumptions.assumeTrue(System.getenv("DISPLAY") != null);
        try {
            Platform.startup(() -> Platform.setImplicitExit(false));
        } catch (IllegalStateException started) {
            Platform.setImplicitExit(false);
        }
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var rows = new java.util.ArrayList<java.util.Map<String, Object>>();
        for (String rule :
                java.util.List.of(
                        "high-request-rate",
                        "web-scan-404",
                        "auth-bruteforce",
                        "server-errors",
                        "high-web-heuristic",
                        "scanner-user-agent"))
            rows.add(
                    java.util.Map.of(
                            "rule_id",
                            "flare-lab-" + rule,
                            "name",
                            rule,
                            "version",
                            0,
                            "state",
                            "UNVERIFIED",
                            "publisher_enabled",
                            false,
                            "template",
                            java.util.Map.of(
                                    "from",
                                    "now-2m",
                                    "severity",
                                    "medium",
                                    "enabled",
                                    true,
                                    "threshold",
                                    java.util.Map.of("value", 30))));
        byte[] catalog = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsBytes(rows);
        server.createContext(
                "/api/siem/v2/rules",
                x -> {
                    byte[] data =
                            x.getRequestURI().getPath().equals("/api/siem/v2/rules")
                                    ? catalog
                                    : "[]".getBytes();
                    x.getResponseHeaders().set("Content-Type", "application/json");
                    x.sendResponseHeaders(200, data.length);
                    try (var out = x.getResponseBody()) {
                        out.write(data);
                    }
                });
        server.start();
        try {
            for (int[] size : new int[][] {{1366, 768}, {1920, 1080}}) {
                var stage = new AtomicReference<Stage>();
                var root = new AtomicReference<BorderPane>();
                var pane = new AtomicReference<RuleWorkbenchPane>();
                var scroll = new AtomicReference<ScrollPane>();
                try {
                    fx(
                            () -> {
                                try {
                                    FXMLLoader loader =
                                            new FXMLLoader(
                                                    FlareSecurityApp.class.getResource(
                                                            "/fxml/dashboard.fxml"));
                                    root.set(loader.load());
                                    ((Label) root.get().lookup("#pageTitle")).setText("Rules ELK");
                                    pane.set(
                                            new RuleWorkbenchPane(
                                                    new SiemApiClient(
                                                            "http://127.0.0.1:"
                                                                    + server.getAddress()
                                                                            .getPort())));
                                    scroll.set(new ScrollPane(pane.get()));
                                    scroll.get().setFitToWidth(true);
                                    root.get().setCenter(scroll.get());
                                    stage.set(new Stage());
                                    stage.get().setScene(new Scene(root.get(), size[0], size[1]));
                                    stage.get()
                                            .getScene()
                                            .getStylesheets()
                                            .add(
                                                    FlareSecurityApp.class
                                                            .getResource("/css/siem.css")
                                                            .toExternalForm());
                                    stage.get().show();
                                } catch (Exception e) {
                                    throw new IllegalStateException(e);
                                }
                            });
                    var ready = new java.util.concurrent.atomic.AtomicBoolean();
                    for (int n = 0; n < 100 && !ready.get(); n++) {
                        fx(
                                () ->
                                        ready.set(
                                                pane.get().lookupAll(".table-view").stream()
                                                        .map(node -> (TableView<?>) node)
                                                        .anyMatch(
                                                                table ->
                                                                        table.getItems().size()
                                                                                == 6)));
                        if (!ready.get()) Thread.sleep(25);
                    }
                    assertTrue(
                            ready.get(), "Six catalog rows must load before layout verification");
                    fx(
                            () -> {
                                root.get().applyCss();
                                root.get().layout();
                                assertTrue(
                                        pane.get().getWidth()
                                                <= scroll.get().getViewportBounds().getWidth() + 2,
                                        "Workbench must fit content width");
                                assertEquals(1, pane.get().lookupAll(".table-view").size());
                                assertNotNull(pane.get().lookup("#elk-rule-list"));
                                assertNull(pane.get().lookup("#automation-pane"));
                                String output = System.getProperty("flare.soc.v2.screenshots");
                                if (output != null)
                                    try {
                                        Files.createDirectories(Path.of(output));
                                        WritableImage snapshot = root.get().snapshot(null, null);
                                        var image =
                                                new java.awt.image.BufferedImage(
                                                        (int) snapshot.getWidth(),
                                                        (int) snapshot.getHeight(),
                                                        java.awt.image.BufferedImage.TYPE_INT_ARGB);
                                        for (int y = 0; y < image.getHeight(); y++)
                                            for (int x = 0; x < image.getWidth(); x++)
                                                image.setRGB(
                                                        x,
                                                        y,
                                                        snapshot.getPixelReader().getArgb(x, y));
                                        javax.imageio.ImageIO.write(
                                                image,
                                                "png",
                                                Path.of(
                                                                output,
                                                                "rules-" + size[0] + "x" + size[1]
                                                                        + ".png")
                                                        .toFile());
                                    } catch (Exception e) {
                                        throw new IllegalStateException(e);
                                    }
                            });
                } finally {
                    fx(
                            () -> {
                                if (pane.get() != null) pane.get().close();
                                if (stage.get() != null) stage.get().close();
                            });
                }
            }
        } finally {
            server.stop(0);
        }
    }
}
