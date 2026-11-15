package com.flarefitness.monitor.ui;

import static com.flarefitness.monitor.ui.V2PaneSupport.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.demo.BrowserDemoRunner;

import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import javafx.util.Duration;

import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;

/** Human response remains in the existing original incident window. */
public final class ValidationCenterPane extends VBox implements AutoCloseable {
    private final SiemApiClient api;
    private final Consumer<String> openIncident;
    private final Label state = label("Đang kiểm tra điều kiện chạy demo…"),
            summary = label("Chưa có lượt kiểm chứng.");
    private final Button start = new Button("Chạy kiểm chứng"),
            cancel = new Button("Dừng"),
            incident = new Button("Mở ca gốc"),
            recover = new Button("Đối chiếu bước chờ");
    private final ComboBox<String> scenario = new ComboBox<>();
    private final TableView<JsonNode> observations = new TableView<>();
    private final Button trace = new Button("Đường đi request");
    private final Timeline timer;
    private BrowserDemoRunner browser;
    private JsonNode run;
    private boolean closed, busy, browserReady, commandPending;
    private boolean enabledConfirmed, readinessBusy, paused;
    private String challengeRequestId, challengeKind, challengeContext;
    private final Set<String> dispatched = new HashSet<>();
    private String startRequest;

    public ValidationCenterPane(SiemApiClient api, Consumer<String> openIncident) {
        super(12);
        this.api = api;
        this.openIncident = openIncident;
        setId("validation-center");
        getStyleClass().add("panel");
        scenario.getItems().setAll("SESSION_REVOKE", "AUTO_SESSION_REVOKE", "AUTO_IP_BLOCK", "GUEST");
        scenario.setValue("SESSION_REVOKE");
        start.setDisable(true);
        cancel.setDisable(true);
        incident.setDisable(true);
        recover.setDisable(true);
        recover.setOnAction(e -> recover());
        trace.setDisable(true);
        trace.setOnAction(e -> trace());
        start.setOnAction(e -> start());
        cancel.setOnAction(e -> cancel());
        incident.setOnAction(
                e -> {
                    if (run != null && !run.path("incident_id").isNull())
                        openIncident.accept(run.path("incident_id").asText());
                });
        observations.getColumns().add(column("Bước", 180, n -> text(n, "kind")));
        observations.getColumns().add(column("Trình duyệt", 100, n -> text(n, "context")));
        observations.getColumns().add(column("HTTP", 80, n -> text(n, "status")));
        observations.getColumns().add(column("Bằng chứng máy chủ", 300, n -> text(n, "proof")));
        observations.getColumns().add(column("Phiên", 250, n -> text(n, "session_id")));
        getChildren()
                .addAll(
                        label("Trung tâm kiểm chứng"),
                        label(
                                "A1 và A2 dùng cùng tài khoản; B1 dùng tài khoản thứ hai. Nhận ca"
                                    + " gốc và thu hồi phiên nguồn để kiểm chứng khả năng cô lập"
                                    + " từng phiên."),
                        new HBox(10, scenario, start, cancel, incident, recover, trace),
                        state,
                        summary,
                        observations);
        timer = new Timeline(new KeyFrame(Duration.seconds(2), e -> poll()));
        timer.setCycleCount(Timeline.INDEFINITE);
        timer.play();
        restore();
    }

    private void restore() {
        busy = true;
        api.v2Read("/validation-runs")
                .whenComplete(
                        (values, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            busy = false;
                                            if (error != null) {
                                                state.setText(
                                                        "Chức năng kiểm chứng chưa bật hoặc chưa"
                                                            + " kết nối được ở môi trường này.");
                                                return;
                                            }
                                            enabledConfirmed = true;
                                            for (var value : values)
                                                if (Set.of("WAITING", "RUNNING")
                                                        .contains(value.path("state").asText())) {
                                                    run = value;
                                                    break;
                                                }
                                            if (run == null && !values.isEmpty())
                                                run = values.get(0);
                                            if (run != null) render();
                                            if (active())
                                                state.setText(
                                                        "Lượt trước chưa kết thúc. Trình duyệt gốc"
                                                            + " không thuộc phiên ứng dụng này;"
                                                            + " dừng lượt cũ trước khi chạy lại.");
                                            else readiness();
                                        }));
    }

    private void readiness() {
        if (!enabledConfirmed || readinessBusy || active()) return;
        readinessBusy = true;
        api.v2Read("/resource-readiness")
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            readinessBusy = false;
                                            start.setDisable(
                                                    busy
                                                            || active()
                                                            || error != null
                                                            || !value.path("can_start")
                                                                    .asBoolean());
                                            state.setText(
                                                    error != null
                                                            ? "Chưa đọc được điều kiện tài nguyên."
                                                            : "Tài nguyên: "
                                                                    + text(value, "state")
                                                                    + " · "
                                                                    + value.path("reasons"));
                                        }));
    }

    private boolean active() {
        return run != null && Set.of("WAITING", "RUNNING").contains(run.path("state").asText());
    }

    private void start() {
        if (busy || active()) return;
        var picker = new FileChooser();
        picker.setTitle("Chọn tệp riêng chứa hai tài khoản demo (quyền 0600)");
        var selected = picker.showOpenDialog(getScene().getWindow());
        if (selected == null) return;
        startRequest = startRequest == null ? UUID.randomUUID().toString() : startRequest;
        busy = true;
        start.setDisable(true);
        state.setText("Đang tạo lượt kiểm chứng…");
        api.v2Write(
                        "/validation-runs",
                        Map.of("request_id", startRequest, "scenario", scenario.getValue()))
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) {
                                                if (value != null
                                                        && Set.of("WAITING", "RUNNING")
                                                                .contains(
                                                                        value.path("state")
                                                                                .asText()))
                                                    api.v2Write(
                                                            "/validation-runs/"
                                                                    + value.path("id").asText()
                                                                    + "/cancel",
                                                            Map.of(
                                                                    "expected_version",
                                                                    value.path("version")
                                                                            .asLong()));
                                                return;
                                            }
                                            busy = false;
                                            if (error != null) {
                                                state.setText(
                                                        com.flarefitness.monitor.controller
                                                                .DashboardController.message(
                                                                error));
                                                start.setDisable(false);
                                                return;
                                            }
                                            run = value;
                                            dispatched.clear();
                                            commandPending = false;
                                            browserReady = false;
                                            paused = false;
                                            challengeRequestId = null;
                                            cancel.setDisable(false);
                                            try {
                                                Path script =
                                                        Path.of(
                                                                        System.getProperty(
                                                                                "flare.soc.validationRunner",
                                                                                "frontend/scripts/soc-demo/runner.mjs"))
                                                                .toAbsolutePath();
                                                browser =
                                                        new BrowserDemoRunner(
                                                                script,
                                                                selected.toPath(),
                                                                scenario.getValue(),
                                                                event ->
                                                                        Platform.runLater(
                                                                                () ->
                                                                                        receive(
                                                                                                event)));
                                                state.setText(
                                                        "Đang mở Chromium và đăng nhập hai tài"
                                                            + " khoản…");
                                            } catch (Exception unavailable) {
                                                state.setText(
                                                        "Không khởi động được trình duyệt demo."
                                                            + " Kiểm tra bản cài runner và tệp tài"
                                                            + " khoản riêng.");
                                                cancel();
                                            }
                                            render();
                                        }));
    }

    private void receive(JsonNode event) {
        if (closed) return;
        switch (event.path("type").asText()) {
            case "ready" -> {
                browserReady = true;
                state.setText("Trình duyệt đã sẵn sàng; đang đo các phiên ban đầu.");
                poll();
            }
            case "observed" -> {
                commandPending = false;
                poll();
            }
            case "stopped" -> {
                browserReady = false;
                commandPending = false;
                if (active()) {
                    state.setText("Trình duyệt đã dừng: " + text(event, "code"));
                    cancel();
                }
            }
            default -> {
                state.setText("Phản hồi trình duyệt không hợp lệ.");
                cancel();
            }
        }
    }

    public void poll() {
        if (closed || busy) return;
        if (!active()) {
            readiness();
            return;
        }
        busy = true;
        api.v2Read("/validation-runs/" + run.path("id").asText())
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            busy = false;
                                            if (error != null) {
                                                state.setText(
                                                        "Chưa đối chiếu được lượt chạy; không tính"
                                                            + " là thành công.");
                                                return;
                                            }
                                            run = value;
                                            render();
                                            if (challengeKind != null
                                                    && observed(challengeKind, challengeContext)) {
                                                commandPending = false;
                                                paused = false;
                                                challengeRequestId = null;
                                                challengeKind = null;
                                                challengeContext = null;
                                                recover.setDisable(true);
                                            }
                                            if (!active()) {
                                                if (browser != null) {
                                                    browser.close();
                                                    browser = null;
                                                }
                                                browserReady = false;
                                                startRequest = null;
                                                start.setDisable(false);
                                                return;
                                            }
                                            if (browserReady && !commandPending && !paused)
                                                advance();
                                        }));
    }

    private boolean observed(String kind, String context) {
        for (var value : run.path("observations"))
            if (kind.equals(value.path("kind").asText())
                    && context.equals(value.path("context").asText())) return true;
        return false;
    }

    private void advance() {
        if ("GUEST".equals(run.path("scenario").asText())) {
            request("DECOY", "GUEST");
            return;
        }
        for (String label : List.of("A1", "A2", "B1"))
            if (!observed("BASELINE", label)) {
                request("BASELINE", label);
                return;
            }
        if (!observed("DECOY", "A1")) {
            request("DECOY", "A1");
            return;
        }
        if (run.path("response_request_id").isMissingNode()
                || run.path("response_request_id").isNull()) return;
        for (String label : List.of("A1", "A2", "B1"))
            if (!observed("AFTER_RESPONSE", label)) {
                request("AFTER_RESPONSE", label);
                return;
            }
    }

    private void request(String kind, String context) {
        String key = kind + ":" + context;
        if (observed(kind, context) || !dispatched.add(key)) return;
        commandPending = true;
        challengeRequestId = UUID.randomUUID().toString();
        challengeKind = kind;
        challengeContext = context;
        api.v2Write(
                        "/validation-runs/" + run.path("id").asText() + "/challenges",
                        Map.of(
                                "request_id",
                                challengeRequestId,
                                "kind",
                                kind,
                                "context",
                                context,
                                "expected_version",
                                run.path("version").asLong()))
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            if (error != null) {
                                                commandPending = false;
                                                paused = true;
                                                recover.setDisable(false);
                                                state.setText(
                                                        "Bước thử chưa được xác nhận. Chọn Đối"
                                                            + " chiếu bước chờ trước khi tiếp"
                                                            + " tục.");
                                                return;
                                            }
                                            try {
                                                browser.send(
                                                        Map.of(
                                                                "type",
                                                                "request",
                                                                "kind",
                                                                kind,
                                                                "context",
                                                                context,
                                                                "nonce",
                                                                value.path("nonce").asText()));
                                            } catch (Exception unavailable) {
                                                commandPending = false;
                                                cancel();
                                            }
                                        }));
    }

    private void recover() {
        if (closed || busy || !active() || challengeRequestId == null) return;
        busy = true;
        recover.setDisable(true);
        api.v2Read(
                        "/validation-runs/"
                                + run.path("id").asText()
                                + "/challenges/"
                                + challengeRequestId)
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            busy = false;
                                            if (error != null) {
                                                recover.setDisable(false);
                                                state.setText(
                                                        "Chưa xác nhận được bước thử. Có thể đối"
                                                            + " chiếu lại hoặc dừng lượt này.");
                                                return;
                                            }
                                            if ("READY".equals(value.path("state").asText())
                                                    && browser != null) {
                                                try {
                                                    browser.send(
                                                            Map.of(
                                                                    "type",
                                                                    "request",
                                                                    "kind",
                                                                    challengeKind,
                                                                    "context",
                                                                    challengeContext,
                                                                    "nonce",
                                                                    value.path("challenge")
                                                                            .path("nonce")
                                                                            .asText()));
                                                    paused = false;
                                                    commandPending = true;
                                                } catch (Exception unavailable) {
                                                    cancel();
                                                }
                                            } else if ("CONSUMED"
                                                    .equals(value.path("state").asText())) poll();
                                            else
                                                state.setText(
                                                        "Bước thử đã hết hạn; hãy dừng và chạy lại"
                                                            + " với các phiên mới.");
                                        }));
    }

    private void render() {
        var values = new ArrayList<JsonNode>();
        run.path("observations").forEach(values::add);
        observations.getItems().setAll(values);
        summary.setText(
                text(run, "id")
                        + " · "
                        + text(run, "state")
                        + " · "
                        + text(run, "phase")
                        + " · "
                        + text(run, "result_code"));
        incident.setDisable(
                run.path("incident_id").isMissingNode() || run.path("incident_id").isNull());
        cancel.setDisable(!active());
        trace.setDisable(!run.path("otel_trace_id").asText("").matches("[0-9a-f]{32}"));
    }

    private void trace() {
        if (run == null) return;
        trace.setDisable(true);
        api.v2Read("/traces/" + run.path("otel_trace_id").asText())
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            render();
                                            if (error != null) {
                                                state.setText(
                                                        "Trace chưa khả dụng; kết quả kiểm chứng"
                                                            + " phiên vẫn độc lập.");
                                                return;
                                            }
                                            var table = new TableView<JsonNode>();
                                            table.getColumns()
                                                    .add(
                                                            column(
                                                                    "Dịch vụ",
                                                                    170,
                                                                    n -> text(n, "service")));
                                            table.getColumns()
                                                    .add(
                                                            column(
                                                                    "Route",
                                                                    180,
                                                                    n -> text(n, "route")));
                                            table.getColumns()
                                                    .add(
                                                            column(
                                                                    "HTTP",
                                                                    70,
                                                                    n -> text(n, "status")));
                                            table.getColumns()
                                                    .add(
                                                            column(
                                                                    "Thời lượng · ms",
                                                                    140,
                                                                    n ->
                                                                            String.format(
                                                                                    java.util.Locale
                                                                                            .ROOT,
                                                                                    "%.2f",
                                                                                    n.path(
                                                                                                            "duration_nanos")
                                                                                                    .asDouble()
                                                                                            / 1_000_000)));
                                            table.getColumns()
                                                    .add(
                                                            column(
                                                                    "Span",
                                                                    180,
                                                                    n -> text(n, "span_id")));
                                            table.getColumns()
                                                    .add(
                                                            column(
                                                                    "Span cha",
                                                                    180,
                                                                    n ->
                                                                            text(
                                                                                    n,
                                                                                    "parent_span_id")));
                                            value.path("spans").forEach(table.getItems()::add);
                                            table.setPrefSize(950, 350);
                                            var dialog = new Dialog<Void>();
                                            dialog.setTitle(
                                                    "Đường đi request · " + text(value, "state"));
                                            dialog.initOwner(getScene().getWindow());
                                            dialog.getDialogPane().setContent(table);
                                            dialog.getDialogPane()
                                                    .getButtonTypes()
                                                    .add(ButtonType.CLOSE);
                                            dialog.show();
                                        }));
    }

    private void cancel() {
        if (browser != null) {
            browser.close();
            browser = null;
        }
        browserReady = false;
        if (!active()) return;
        api.v2Write(
                        "/validation-runs/" + run.path("id").asText() + "/cancel",
                        Map.of("expected_version", run.path("version").asLong()))
                .whenComplete(
                        (value, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            if (error == null) {
                                                run = value;
                                                render();
                                                startRequest = null;
                                                start.setDisable(false);
                                            } else
                                                state.setText(
                                                        "Trình duyệt đã dừng; trạng thái hủy chưa"
                                                            + " xác nhận. Hãy làm mới lượt chạy.");
                                        }));
    }

    @Override
    public void close() {
        if (closed) return;
        timer.stop();
        cancel();
        closed = true;
    }
}
