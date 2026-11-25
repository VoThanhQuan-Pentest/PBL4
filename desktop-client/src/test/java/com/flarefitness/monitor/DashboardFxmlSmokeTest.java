package com.flarefitness.monitor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.flarefitness.monitor.model.SiemModels;
import com.flarefitness.monitor.ui.OverviewPane;
import java.awt.image.BufferedImage;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import javax.imageio.ImageIO;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.PieChart;
import javafx.scene.control.Button;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import org.junit.jupiter.api.Test;

class DashboardFxmlSmokeTest {
    @Test
    void rendersV54DashboardChartsAndKeepsDistributionFilters() throws Exception {
        assumeTrue(System.getenv("DISPLAY") != null, "JavaFX rendering requires a display or xvfb-run");
        try {
            Platform.startup(() -> Platform.setImplicitExit(false));
        } catch (IllegalStateException alreadyRunning) {
            // The toolkit is shared by tests in the same JVM.
            Platform.setImplicitExit(false);
        }
        CountDownLatch finished = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Platform.runLater(() -> {
            Stage stage = null;
            try {
                FXMLLoader loader = new FXMLLoader(FlareSecurityApp.class.getResource("/fxml/dashboard.fxml"));
                BorderPane root = loader.load();
                assertNotNull(loader.getController());
                VBox host = (VBox) root.getCenter();
                AtomicReference<OverviewPane.ChartFilter> filter = new AtomicReference<>();
                OverviewPane overview = new OverviewPane(filter::set, () -> { });
                LocalDateTime now = LocalDateTime.of(2026, 11, 23, 5, 0);
                var summary = new SiemModels.DashboardSummary(now.minusDays(1), now,
                        22, 15, 2, 5,
                        Map.of("URGENT", 3L, "HIGH", 7L, "MEDIUM", 8L, "LOW", 4L),
                        Map.of("NEW", 9L, "IN_PROGRESS", 8L, "CLOSED", 5L),
                        Map.of("INVESTIGATE", 20L, "POTENTIAL_NOISE", 2L),
                        Map.of("ELASTIC", 12L, "CORRELATION", 6L, "PREVENTION", 3L, "UNKNOWN", 1L, "MANUAL", 0L));
                overview.update(summary);
                int[] counts = {1, 3, 2, 4, 2, 5, 7, 4, 9, 8, 6, 4, 5, 3, 2, 3, 6, 7, 10, 8, 6, 5, 4, 2};
                var metrics = new SiemModels.InvestigationMetrics(17, 7, 5, 2,
                        IntStream.range(0, counts.length).mapToObj(index -> new SiemModels.InvestigationTrend(
                                now.minusHours(counts.length - 1 - index).toString(), counts[index])).toList());
                overview.updateMetrics(metrics);
                ScrollPane scroll = new ScrollPane(overview);
                scroll.setFitToWidth(true);
                host.getChildren().add(scroll);
                VBox.setVgrow(scroll, Priority.ALWAYS);
                stage = new Stage();
                stage.setScene(new Scene(root, 1440, 900));
                stage.getScene().getStylesheets().add(FlareSecurityApp.class
                        .getResource("/css/siem.css").toExternalForm());
                stage.show();
                root.applyCss();
                root.layout();
                assertEquals(7, root.lookupAll(".nav-button").size());
                assertEquals(java.util.Set.of("Dashboard","Incident queue","Block IP","Block account","Rules ELK","History","GeoIP & IP intelligence"),
                        root.lookupAll(".nav-button").stream().map(node -> ((javafx.scene.control.Button)node).getText()).collect(java.util.stream.Collectors.toSet()));
                assertEquals(2, root.lookupAll(".donut-card").size());
                assertEquals(1, root.lookupAll(".bar-chart").size());
                assertEquals(4, root.lookupAll(".metric-card").size());
                assertNull(root.lookup(".table-view"));
                var severity = (PieChart) root.lookup("#overview-severity-pie");
                var source = (PieChart) root.lookup("#overview-origin-pie");
                assertEquals(4, severity.getData().size());
                assertEquals(4, source.getData().size());
                assertTrue(root.lookupAll(".donut-total").stream().map(javafx.scene.control.Label.class::cast)
                        .allMatch(label -> "22".equals(label.getText())));
                Button urgent = root.lookupAll(".donut-legend-button").stream().map(Button.class::cast)
                        .filter(button -> "URGENT".equals(button.getUserData())).findFirst().orElseThrow();
                urgent.fire();
                assertEquals(new OverviewPane.ChartFilter("severity", "URGENT"), filter.get());
                var firstSource = source.getData().getFirst().getNode();
                assertNotNull(firstSource.getOnMouseClicked());
                firstSource.getOnMouseClicked().handle(null);
                assertEquals(new OverviewPane.ChartFilter("origin", "ELASTIC"), filter.get());
                overview.update(summary);
                assertSame(firstSource, source.getData().getFirst().getNode());
                var trend = (BarChart<?, ?>) root.lookup(".bar-chart");
                assertEquals(24, trend.getData().getFirst().getData().size());
                var series = trend.getData().getFirst();
                overview.updateMetrics(metrics);
                assertSame(series, trend.getData().getFirst());
                assertTrue(source.localToScene(source.getBoundsInLocal()).getMinY()
                        < trend.localToScene(trend.getBoundsInLocal()).getMinY());
                String screenshot = System.getProperty("flare.soc.screenshot");
                if (screenshot != null && !screenshot.isBlank()) {
                    WritableImage snapshot = root.snapshot(null, null);
                    BufferedImage image = new BufferedImage((int) snapshot.getWidth(),
                            (int) snapshot.getHeight(), BufferedImage.TYPE_INT_ARGB);
                    for (int y = 0; y < image.getHeight(); y++) {
                        for (int x = 0; x < image.getWidth(); x++) {
                            image.setRGB(x, y, snapshot.getPixelReader().getArgb(x, y));
                        }
                    }
                    ImageIO.write(image, "png", Path.of(screenshot).toFile());
                }
                root.resize(1014, 730);
                root.layout();
                root.layout();
                var ringBounds = severity.localToScene(severity.getBoundsInLocal());
                var legendBounds = urgent.localToScene(urgent.getBoundsInLocal());
                assertTrue(legendBounds.getMinY() >= ringBounds.getMaxY(),
                        "At compact width the legend should move below the ring");
                assertTrue(source.localToScene(source.getBoundsInLocal()).getMaxX() <= root.getWidth(),
                        "The two chart cards must fit the compact window");
            } catch (Throwable throwable) {
                failure.set(throwable);
            } finally {
                if (stage != null) stage.close();
                finished.countDown();
            }
        });
        org.junit.jupiter.api.Assertions.assertTrue(finished.await(30, TimeUnit.SECONDS), "JavaFX render timed out");
        if (failure.get() != null) throw new AssertionError("JavaFX dashboard render failed", failure.get());
    }
}
