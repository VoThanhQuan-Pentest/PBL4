package com.flarefitness.monitor;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.controller.DashboardController;
import com.flarefitness.monitor.model.SiemModels;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.imageio.ImageIO;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.BorderPane;
import javafx.stage.Stage;
import org.junit.jupiter.api.Test;

/** Opt-in acceptance against the deployed owned AWS lab, never a synthetic UI fixture. */
class AwsJavaFxLiveTest {
    @Test
    void authenticatesSocAndRendersTheCloudDashboard() throws Exception {
        String credentialFile = System.getenv("FLARE_AWS_LIVE_CREDENTIALS");
        String outputDirectory = System.getenv("FLARE_AWS_LIVE_OUTPUT");
        assumeTrue(credentialFile != null && outputDirectory != null,
                "AWS live acceptance requires explicit private credentials and output directory");
        assumeTrue(System.getenv("DISPLAY") != null, "Use xvfb-run for JavaFX rendering");
        Path credentialPath = Path.of(credentialFile);
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(credentialPath));
        ObjectMapper mapper = new ObjectMapper();
        var credential = mapper.readTree(credentialPath.toFile()).path("accounts").path("soc");
        String origin = System.getenv().getOrDefault("FLARE_AWS_LIVE_ORIGIN", "http://127.0.0.1:18089");
        SiemApiClient api = new SiemApiClient(origin);
        var login = api.login(credential.path("username").asText(), credential.path("password").asText())
                .get(20, TimeUnit.SECONDS);
        assertEquals(credential.path("id").asText(), login.user().id());
        assertEquals("SOC", login.user().role());
        var status = api.status().get(15, TimeUnit.SECONDS);
        assertTrue(status.enabled());
        assertTrue(status.elasticsearchAvailable());
        var incidents = api.incidents(SiemModels.IncidentQuery.openPriority()).get(15, TimeUnit.SECONDS);

        String accountIp=System.getenv("FLARE_AWS_LIVE_ACCOUNT_IP");
        if(accountIp!=null){
            var matching=incidents.content().stream().filter(i->accountIp.equals(i.sourceIp())).map(SiemModels.Incident::id).toList();
            assertFalse(matching.isEmpty(),"Expected the account-context test IP in open incidents");
            var contexts=api.queueSummaries(matching).get(20,TimeUnit.SECONDS);
            assertTrue(contexts.content().stream().anyMatch(entry->entry.accountContext()!=null && entry.accountContext().accounts().stream().anyMatch(account->"ai_demo01".equals(account.username()))),"Authenticated backend account context must reach the desktop client");
        }

        Path output = Path.of(outputDirectory);
        Files.createDirectories(output);
        Files.setPosixFilePermissions(output, PosixFilePermissions.fromString("rwx------"));
        try {
            Platform.startup(() -> { });
        } catch (IllegalStateException alreadyRunning) {
            // Toolkit can be shared with the ordinary FXML tests.
        }
        CountDownLatch loaded = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        AtomicReference<BorderPane> rootRef = new AtomicReference<>();
        AtomicReference<Stage> stageRef = new AtomicReference<>();
        AtomicReference<DashboardController> controllerRef = new AtomicReference<>();
        Platform.runLater(() -> {
            try {
                FXMLLoader loader = new FXMLLoader(FlareSecurityApp.class.getResource("/fxml/dashboard.fxml"));
                BorderPane root = loader.load();
                DashboardController controller = loader.getController();controllerRef.set(controller);
                Stage stage = new Stage();
                stage.setScene(new Scene(root, 1440, 1000));
                stage.getScene().getStylesheets().add(FlareSecurityApp.class.getResource("/css/siem.css").toExternalForm());
                rootRef.set(root);
                stageRef.set(stage);
                controller.initializeSession(api, login.user());
                stage.show();
            } catch (Throwable error) {
                failure.set(error);
            } finally {
                loaded.countDown();
            }
        });
        assertTrue(loaded.await(20, TimeUnit.SECONDS));
        if (failure.get() != null) throw new AssertionError("Live FXML initialization failed", failure.get());
        boolean rendered = false;
        try {
            for (int attempt = 0; attempt < 60 && !rendered; attempt++) {
                CountDownLatch inspected = new CountDownLatch(1);
                AtomicReference<Boolean> ready = new AtomicReference<>(false);
                Platform.runLater(() -> {
                    try {
                        BorderPane root = rootRef.get();
                        Label connection = (Label) root.lookup("#connectionLabel");
                        if (connection != null && "ELASTIC ONLINE".equals(connection.getText())
                                && root.lookupAll(".metric-value").stream().filter(Label.class::isInstance)
                                    .map(Label.class::cast).allMatch(label -> label.getText().matches("\\d+(?:\\.\\d{3})*"))) {
                            root.applyCss();
                            root.layout();
                            assertEquals(4, root.lookupAll(".metric-card").size());
                            assertEquals(6, root.lookupAll(".nav-button").size());
                            WritableImage snapshot = root.snapshot(null, null);
                            BufferedImage image = new BufferedImage((int) snapshot.getWidth(),
                                    (int) snapshot.getHeight(), BufferedImage.TYPE_INT_ARGB);
                            for (int y = 0; y < image.getHeight(); y++) {
                                for (int x = 0; x < image.getWidth(); x++) {
                                    image.setRGB(x, y, snapshot.getPixelReader().getArgb(x, y));
                                }
                            }
                            ImageIO.write(image, "png", output.resolve("javafx-aws-soc.png").toFile());
                            ready.set(true);
                        }
                    } catch (Throwable error) {
                        failure.set(error);
                    } finally {
                        inspected.countDown();
                    }
                });
                assertTrue(inspected.await(10, TimeUnit.SECONDS));
                if (failure.get() != null) throw new AssertionError("Live dashboard render failed", failure.get());
                rendered = ready.get();
                if (!rendered) Thread.sleep(500);
            }
            assertTrue(rendered, "Dashboard must render successful responses from AWS, not fixture data");
            for (String page : new String[]{"Incident queue", "GeoIP & IP intelligence", "Block IP", "Block account", "History"}) {
                CountDownLatch navigated = new CountDownLatch(1);
                Platform.runLater(() -> {
                    try {
                        rootRef.get().lookupAll(".nav-button").stream()
                                .filter(javafx.scene.control.Button.class::isInstance)
                                .map(javafx.scene.control.Button.class::cast)
                                .filter(button -> page.equals(button.getText())).findFirst().orElseThrow().fire();
                        if("Incident queue".equals(page)&&accountIp!=null){
                            var search=rootRef.get().lookupAll(".text-field").stream().filter(javafx.scene.control.TextField.class::isInstance)
                                .map(javafx.scene.control.TextField.class::cast).filter(field->"Search IP, rule or incident title".equals(field.getPromptText())).findFirst().orElseThrow();
                            search.setText(accountIp);search.fireEvent(new javafx.event.ActionEvent());
                        }
                    } catch (Throwable error) { failure.set(error); }
                    finally { navigated.countDown(); }
                });
                assertTrue(navigated.await(10, TimeUnit.SECONDS));
                if (failure.get() != null) throw new AssertionError("Navigation failed", failure.get());
                boolean populated = false;
                for (int attempt = 0; attempt < 40 && !populated; attempt++) {
                    CountDownLatch inspected = new CountDownLatch(1);
                    AtomicReference<Boolean> ready = new AtomicReference<>(false);
                    Platform.runLater(() -> {
                        if("Block account".equals(page)){
                            ready.set(rootRef.get().lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast).anyMatch(label->label.getText().matches("[0-9]+ bản ghi khóa tài khoản")));
                            inspected.countDown();return;
                        }
                        ready.set(rootRef.get().lookupAll(".table-view").stream()
                                .filter(javafx.scene.control.TableView.class::isInstance)
                                .map(javafx.scene.control.TableView.class::cast)
                                .anyMatch(table -> !table.getItems().isEmpty()));
                        inspected.countDown();
                    });
                    assertTrue(inspected.await(10, TimeUnit.SECONDS));
                    populated = ready.get();
                    if (!populated) Thread.sleep(500);
                }
                assertTrue(populated, "Live table must load: " + page);
                for (int width : new int[]{1366, 1920}) {
                    CountDownLatch resized = new CountDownLatch(1);
                    Platform.runLater(() -> { stageRef.get().setWidth(width); stageRef.get().setHeight(1000); resized.countDown(); });
                    assertTrue(resized.await(10,TimeUnit.SECONDS));
                    Thread.sleep(300);
                    CountDownLatch captured = new CountDownLatch(1);
                    Platform.runLater(() -> {
                        try {
                            BorderPane root = rootRef.get(); root.applyCss(); root.layout();
                            assertTrue(root.lookupAll(".button").stream().filter(javafx.scene.control.Button.class::isInstance).map(javafx.scene.control.Button.class::cast).noneMatch(button->java.util.Set.of("Admin / Health","Signatures","Mở xử lý","ELK Discover").contains(button.getText())));
                            if (page.equals("Incident queue")) {
                                var table = root.lookupAll(".table-view").stream()
                                        .filter(javafx.scene.control.TableView.class::isInstance)
                                        .map(javafx.scene.control.TableView.class::cast).findFirst().orElseThrow();
                                assertTrue(table.getColumns().stream().noneMatch(c -> ((javafx.scene.control.TableColumn<?,?>) c).isSortable()));
                            }
                            WritableImage snapshot = root.snapshot(null, null);
                            BufferedImage image = new BufferedImage((int) snapshot.getWidth(), (int) snapshot.getHeight(), BufferedImage.TYPE_INT_ARGB);
                            for (int y=0;y<image.getHeight();y++) for (int x=0;x<image.getWidth();x++)
                                image.setRGB(x,y,snapshot.getPixelReader().getArgb(x,y));
                            ImageIO.write(image,"png",output.resolve(page.replaceAll("[^A-Za-z]+","-")+"-"+width+".png").toFile());
                        } catch (Throwable error) { failure.set(error); }
                        finally { captured.countDown(); }
                    });
                    assertTrue(captured.await(15,TimeUnit.SECONDS));
                    if(failure.get()!=null)throw new AssertionError("Live page snapshot failed",failure.get());
                }
            }
            var sample=incidents.content().stream().findFirst().orElseThrow();
            CountDownLatch opened=new CountDownLatch(1);
            Platform.runLater(()->{try{var method=DashboardController.class.getDeclaredMethod("openIncident",String.class);method.setAccessible(true);method.invoke(controllerRef.get(),sample.id());}
                catch(Throwable error){failure.set(error);}finally{opened.countDown();}});
            assertTrue(opened.await(10,TimeUnit.SECONDS));
            boolean detailLoaded=false;
            for(int attempt=0;attempt<60&&!detailLoaded;attempt++){
                CountDownLatch inspected=new CountDownLatch(1);AtomicReference<Boolean> ready=new AtomicReference<>(false);
                Platform.runLater(()->{try{
                    var detail=javafx.stage.Window.getWindows().stream().filter(javafx.stage.Stage.class::isInstance).map(javafx.stage.Stage.class::cast)
                        .filter(stage->stage.getTitle()!=null&&stage.getTitle().startsWith("Incident ·")).findFirst();
                    if(detail.isPresent()&&detail.get().getScene().lookup("#incident-tabs") instanceof javafx.scene.control.TabPane tabs){
                        assertEquals(java.util.List.of("Thông tin log"),tabs.getTabs().stream().map(javafx.scene.control.Tab::getText).toList());var root=detail.get().getScene().getRoot();root.applyCss();root.layout();
                        boolean rows=root.lookupAll(".button").stream().filter(javafx.scene.control.Button.class::isInstance).map(javafx.scene.control.Button.class::cast).anyMatch(button->button.getText().equals("Khóa tài khoản"));
                        rows=rows && root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast).noneMatch(label->label.getText().equals("Đang đối chiếu bằng chứng…"));
                        if(rows){WritableImage snapshot=root.snapshot(null,null);BufferedImage picture=new BufferedImage((int)snapshot.getWidth(),(int)snapshot.getHeight(),BufferedImage.TYPE_INT_ARGB);
                            for(int y=0;y<picture.getHeight();y++)for(int x=0;x<picture.getWidth();x++)picture.setRGB(x,y,snapshot.getPixelReader().getArgb(x,y));
                            ImageIO.write(picture,"png",output.resolve("Incident-detail-live.png").toFile());ready.set(true);}
                    }
                }catch(Throwable error){failure.set(error);}finally{inspected.countDown();}});
                assertTrue(inspected.await(10,TimeUnit.SECONDS));if(failure.get()!=null)throw new AssertionError("Live detail failed",failure.get());
                detailLoaded=ready.get();if(!detailLoaded)Thread.sleep(300);
            }
            assertTrue(detailLoaded,"Live incident detail must show account actions without a timeline tab");
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("passed", true);
            result.put("environment", "AWS");
            result.put("render_mode", "JavaFX on Xvfb");
            result.put("server", origin);
            result.put("role", "SOC");
            result.put("open_incidents", incidents.totalElements());
            result.put("observed_at", Instant.now().toString());
            mapper.writeValue(output.resolve("javafx-live-result.json").toFile(), result);
        } finally {
            try { api.logout().get(15, TimeUnit.SECONDS); }
            finally { Platform.runLater(() -> {controllerRef.get().dispose();stageRef.get().close();}); }
        }
    }
}
