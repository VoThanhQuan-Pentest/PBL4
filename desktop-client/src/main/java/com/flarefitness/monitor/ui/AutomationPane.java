package com.flarefitness.monitor.ui;

import static com.flarefitness.monitor.ui.V2PaneSupport.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;

import javafx.animation.*;
import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.util.Duration;

import java.util.*;
import java.util.concurrent.CompletableFuture;

/** Bounded demo controls. Refreshes never overwrite the operator's form. */
public final class AutomationPane extends VBox implements AutoCloseable {
    private final SiemApiClient api;
    private final Label state = label("Tự động phản ứng mặc định OFF.");
    private final TextField targets = new TextField(), reason = new TextField();
    private final ComboBox<String> mode = new ComboBox<>(), scenario = new ComboBox<>();
    private final TableView<JsonNode> decisions = new TableView<>();
    private final TextArea proof = new TextArea();
    private final Timeline timer;
    private final Button arm = new Button("Bật demo 30 phút"),
            stop = new Button("Dừng quyết định mới"),
            releaseAll = new Button("Gỡ block tự động của lượt này"),
            release = new Button("Gỡ block / False-positive"),
            reset = new Button("Cho phép test lại"),
            recover = new Button("Đối chiếu thao tác chờ"),
            next = new Button("Tiếp"),
            previous = new Button("Trước");
    private JsonNode active, lastSession;
    private boolean closed, busy, enabled;
    private String pendingRequest;
    private int page;

    public AutomationPane(SiemApiClient api) {
        super(8);
        this.api = api;
        setId("automation-pane");
        mode.getItems().setAll("OBSERVE", "ENFORCE");
        mode.setValue("OBSERVE");
        scenario.getItems().setAll("IP_BLOCK", "AUTO_SESSION_REVOKE", "MANUAL_SESSION_REVOKE");
        scenario.setValue("IP_BLOCK");
        targets.setPromptText("Tối đa 5 IP công khai, phân cách bằng dấu phẩy; không CIDR");
        reason.setPromptText("Lý do 10–2000 ký tự");
        proof.setEditable(false);
        proof.setWrapText(true);
        proof.setPrefRowCount(5);
        decisions
                .getColumns()
                .addAll(
                        column("Thời gian · UTC+7", 190, n -> time(n, "created_at")),
                        column("Rule", 225, n -> IncidentPresentation.ruleName(text(n, "rule_id"))),
                        column("Mục tiêu", 250, n -> text(n, "target")),
                        column("Hành động", 140, n -> text(n, "action")),
                        column("Trạng thái", 160, n -> text(n, "state")),
                        column("Hết hạn · UTC+7", 190, n -> time(n, "expires_at")),
                        column("Policy", 80, n -> text(n, "policy_version")));
        decisions.setPrefHeight(220);
        decisions
                .getSelectionModel()
                .selectedItemProperty()
                .addListener(
                        (o, a, b) -> {
                            if (b != null) details(b);
                        });
        arm.setOnAction(e -> start());
        stop.setOnAction(e -> sessionAction("stop"));
        releaseAll.setOnAction(e -> sessionAction("release-blocks"));
        release.setOnAction(e -> decisionAction("release"));
        reset.setOnAction(e -> decisionAction("reset-cooldown"));
        recover.setOnAction(e -> recover());
        next.setOnAction(
                e -> {
                    page++;
                    load();
                });
        previous.setOnAction(
                e -> {
                    if (page > 0) {
                        page--;
                        load();
                    }
                });
        getChildren()
                .addAll(
                        label("Tự động phản ứng · chỉ trong phạm vi demo đã chọn"),
                        label(
                                "Chặn IP ảnh hưởng mọi thiết bị cùng NAT. Thu hồi phiên chỉ áp dụng"
                                        + " đúng phiên nguồn. Khóa tài khoản vẫn do SOC."),
                        state,
                        targets,
                        new FlowPane(8, 8, mode, scenario),
                        reason,
                        new FlowPane(8, 8, arm, stop, releaseAll, recover),
                        decisions,
                        new FlowPane(8, 8, previous, next, release, reset),
                        proof);
        timer = new Timeline(new KeyFrame(Duration.seconds(10), e -> load()));
        timer.setCycleCount(Timeline.INDEFINITE);
        timer.play();
        load();
    }

    private Map<String, Object> mutation(JsonNode row) {
        String explanation = reason.getText().trim();
        if (explanation.length() < 10 || explanation.length() > 2000) {
            state.setText("Nhập lý do 10–2000 ký tự.");
            return null;
        }
        pendingRequest = UUID.randomUUID().toString();
        return Map.of(
                "expected_version",
                row.path("version").asLong(),
                "request_id",
                pendingRequest,
                "reason",
                explanation);
    }

    private void start() {
        var ips =
                Arrays.stream(targets.getText().split(","))
                        .map(String::trim)
                        .filter(x -> !x.isEmpty())
                        .toList();
        String explanation = reason.getText().trim();
        if (ips.isEmpty()
                || ips.size() > 5
                || explanation.length() < 10
                || explanation.length() > 2000) {
            state.setText("Cần 1–5 IP và lý do 10–2000 ký tự.");
            return;
        }
        if (!confirm(
                "Bật "
                        + mode.getValue()
                        + " trong 30 phút cho "
                        + String.join(", ", ips)
                        + "? IP block sẽ ảnh hưởng cả người dùng chung NAT.")) return;
        pendingRequest = UUID.randomUUID().toString();
        run(
                api.v2Write(
                        "/automation/sessions",
                        Map.of(
                                "request_id",
                                pendingRequest,
                                "mode",
                                mode.getValue(),
                                "scenario",
                                scenario.getValue(),
                                "ips",
                                ips,
                                "reason",
                                explanation)));
    }

    private void sessionAction(String action) {
        JsonNode current = active != null && active.has("id") ? active : lastSession;
        if (current == null || !current.has("id")) return;
        if (action.equals("stop") && (active == null || !active.has("id"))) return;
        var input = mutation(current);
        if (input != null)
            run(api.v2Write("/automation/sessions/" + text(current, "id") + "/" + action, input));
    }

    private void decisionAction(String action) {
        var row = decisions.getSelectionModel().getSelectedItem();
        if (row == null) return;
        if (!confirm(
                action.equals("release")
                        ? "Gỡ block này và ngăn chặn lại bởi alert cũ?"
                        : "Xóa cooldown để tiếp tục test bằng request mới?")) return;
        var input = mutation(row);
        if (input != null)
            run(api.v2Write("/automation/decisions/" + text(row, "id") + "/" + action, input));
    }

    private void run(CompletableFuture<JsonNode> call) {
        busy = true;
        buttons();
        call.whenComplete(
                (data, error) ->
                        Platform.runLater(
                                () -> {
                                    if (closed) return;
                                    busy = false;
                                    if (error != null) {
                                        Throwable cause = error;
                                        while (cause.getCause() != null) cause = cause.getCause();
                                        if (cause
                                                        instanceof
                                                        com.flarefitness.monitor.api
                                                                        .SiemApiException
                                                                rejected
                                                && rejected.getStatusCode() >= 400
                                                && rejected.getStatusCode() < 500
                                                && rejected.getStatusCode() != 408)
                                            pendingRequest = null;
                                        state.setText(
                                                "Chưa xác nhận thành công: "
                                                        + com.flarefitness.monitor.controller
                                                                .DashboardController.message(error)
                                                        + ". Dùng Đối chiếu thao tác chờ.");
                                        buttons();
                                    } else {
                                        pendingRequest = null;
                                        if (data.path("id").asText().startsWith("auto-demo-"))
                                            lastSession = data;
                                        state.setText(
                                                "Đã ghi nhận thao tác; đang đọc lại trạng thái"
                                                        + " gateway.");
                                        load();
                                    }
                                }));
    }

    private void recover() {
        if (pendingRequest == null) {
            load();
            return;
        }
        busy = true;
        buttons();
        api.v2Read("/automation/operations/" + pendingRequest)
                .whenComplete(
                        (data, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            busy = false;
                                            if (error == null) {
                                                pendingRequest = null;
                                                state.setText("Đã đối chiếu thao tác.");
                                                load();
                                            } else {
                                                state.setText(
                                                        "Chưa tìm thấy kết quả. Không tự gửi lại"
                                                                + " thao tác.");
                                                buttons();
                                            }
                                        }));
    }

    private void details(JsonNode row) {
        api.v2Read("/automation/decisions/" + text(row, "id"))
                .whenComplete(
                        (data, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed
                                                    || decisions
                                                                    .getSelectionModel()
                                                                    .getSelectedItem()
                                                            != row) return;
                                            proof.setText(
                                                    error == null
                                                            ? "SYSTEM · "
                                                                    + text(data, "reason")
                                                                    + "\nCa gốc: "
                                                                    + IncidentPresentation.shortId(text(data, "incident_id"))
                                                                    + "\n"
                                                                    + evidenceSummary(
                                                                            data.path("evidence"))
                                                            : "Chưa tải được bằng chứng.");
                                        }));
    }

    private static String evidenceSummary(JsonNode values) {
        var result =
                new StringBuilder("Bằng chứng request: ")
                        .append(values.size())
                        .append(" · hiển thị tối đa10 mẫu\n");
        for (int i = 0; i < Math.min(10, values.size()); i++) {
            var v = values.get(i);
            result.append(text(v, "request_id"))
                    .append(" · ")
                    .append(time(v, "occurred_at"))
                    .append(" UTC+7\n")
                    .append(text(v, "source_index"))
                    .append(" / ")
                    .append(text(v, "source_document_id"))
                    .append('\n');
        }
        return result.toString();
    }

    private void buttons() {
        arm.setDisable(
                busy || !enabled || active != null && active.has("id") || pendingRequest != null);
        stop.setDisable(busy || active == null || !active.has("id"));
        releaseAll.setDisable(
                busy
                        || (active == null || !active.has("id"))
                                && (lastSession == null || !lastSession.has("id")));
        release.setDisable(busy || !enabled);
        reset.setDisable(busy || !enabled);
        recover.setDisable(busy);
        previous.setDisable(busy || page == 0);
        next.setDisable(busy);
    }

    private void load() {
        if (closed || busy) return;
        busy = true;
        buttons();
        String selected =
                decisions.getSelectionModel().getSelectedItem() == null
                        ? null
                        : text(decisions.getSelectionModel().getSelectedItem(), "id");
        api.v2Read("/automation")
                .thenCombine(
                        api.v2Read("/automation/decisions?page=" + page + "&size=25"),
                        (status, list) -> new JsonNode[] {status, list})
                .whenComplete(
                        (result, error) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed) return;
                                            busy = false;
                                            if (error != null) {
                                                state.setText(
                                                        com.flarefitness.monitor.controller
                                                                .DashboardController.message(
                                                                error));
                                                buttons();
                                                return;
                                            }
                                            enabled = result[0].path("enabled").asBoolean();
                                            active = result[0].path("active");
                                            if (active.has("id")) lastSession = active;
                                            state.setText(
                                                    enabled
                                                            ? "Chế độ: "
                                                                    + text(result[0], "mode")
                                                                    + (active.has("id")
                                                                            ? " · "
                                                                                    + text(
                                                                                            active,
                                                                                            "scenario")
                                                                                    + " · hết hạn "
                                                                                    + time(
                                                                                            active,
                                                                                            "expires_at")
                                                                            : " · chưa bật demo")
                                                            : "Tự động phản ứng OFF · cấu hình"
                                                                    + " server chưa bật.");
                                            if (result[0].path("recent_candidates").size() > 0) {
                                                var last =
                                                        result[0].path("recent_candidates").get(0);
                                                if (last.path("reason").isTextual())
                                                    state.setText(
                                                            state.getText()
                                                                    + " · gần nhất: "
                                                                    + text(last, "reason"));
                                            }
                                            var values = new ArrayList<JsonNode>();
                                            result[1].path("content").forEach(values::add);
                                            decisions.getItems().setAll(values);
                                            if (selected != null)
                                                for (var v : values)
                                                    if (selected.equals(text(v, "id")))
                                                        decisions.getSelectionModel().select(v);
                                            buttons();
                                            next.setDisable(
                                                    (long) (page + 1) * 25
                                                            >= result[1].path("total").asLong());
                                        }));
    }

    @Override
    public void close() {
        closed = true;
        timer.stop();
    }
}
