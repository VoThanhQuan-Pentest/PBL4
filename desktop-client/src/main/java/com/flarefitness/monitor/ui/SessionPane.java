package com.flarefitness.monitor.ui;

import static com.flarefitness.monitor.ui.V2PaneSupport.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.model.SiemModels;

import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

public final class SessionPane extends VBox implements AutoCloseable {
    private final SiemApiClient api;
    private final SiemModels.Incident incident;
    private final SiemModels.ResponseAccount account;
    private final Runnable changed;
    private final TableView<JsonNode> table = new TableView<>();
    private final Label state = label("Đang tải các phiên được ghi nhận…");
    private final Button refresh = new Button("Làm mới phiên"),
            revoke = new Button("Thu hồi phiên đã chọn"),
            next = new Button("Next →"),
            previous = new Button("← Previous");
    private final AtomicLong generation = new AtomicLong();
    private boolean closed, busy, responseEnabled;
    private String sourceSessionId="";
    private int page;

    public SessionPane(
            SiemApiClient api,
            SiemModels.Incident incident,
            SiemModels.ResponseAccount account,
            boolean permitted,
            Runnable changed) {
        super(8);
        this.api = api;
        this.incident = incident;
        this.account = account;
        this.changed = changed;
        setId("session-management");
        table.getColumns().add(column("Phiên", 140, n -> text(n, "id")));
        table.getColumns().add(column("Trình duyệt", 110, n -> text(n, "browser_family")));
        table.getColumns().add(column("IP gần nhất", 160, n -> text(n, "last_ip")));
        table.getColumns().add(column("Hoạt động · UTC+7", 200, n -> time(n, "last_seen_at")));
        table.getColumns().add(column("Hết hạn · UTC+7", 200, n -> time(n, "expires_at")));
        table.getColumns().add(column("Trạng thái", 100, n -> text(n, "state")));
        table.setPrefHeight(220);
        refresh.setOnAction(e -> load());
        previous.setOnAction(
                e -> {
                    if (page > 0) {
                        page--;
                        load();
                    }
                });
        next.setOnAction(
                e -> {
                    page++;
                    load();
                });
        revoke.setDisable(true);
        revoke.setId("revoke-single-session");
        revoke.setOnAction(
                e -> {
                    var row = table.getSelectionModel().getSelectedItem();
                    if (row == null || !responseEnabled || !permitted) return;
                    String why = reason("Thu hồi phiên của " + account.username());
                    if (why == null
                            || !confirm(
                                    "Chỉ thu hồi phiên được chọn của "
                                            + account.username()
                                            + "? Các phiên khác được giữ nguyên.")) return;
                    revoke.setDisable(true);
                    result(
                            api.v2Write(
                                    "/incidents/"
                                            + encode(incident.id())
                                            + "/sessions/"
                                            + encode(text(row, "id"))
                                            + "/revoke",
                                    Map.of(
                                            "target_user_id",
                                            account.id(),
                                            "expected_version",
                                            incident.version(),
                                            "request_id",
                                            UUID.randomUUID().toString(),
                                            "reason",
                                            why)),
                            state,
                            success -> {
                                state.setText("Phiên đã được thu hồi.");
                                changed.run();
                            });
                });
        table.getSelectionModel()
                .selectedItemProperty()
                .addListener(
                        (o, old, row) ->
                                revoke.setDisable(
                                        !permitted
                                                || !responseEnabled
                                                || row == null
                                                || !sourceSessionId.isBlank()&&!sourceSessionId.equals(text(row,"id"))
                                                || !"ACTIVE".equals(text(row, "state"))));
        getChildren()
                .addAll(
                        label(
                                "Phiên của "
                                        + account.username()
                                        + " · chỉ các phiên đã được server ghi nhận; thông tin"
                                        + " trình duyệt là dấu hiệu tham khảo."),
                        state,
                        new FlowPane(8, 8, refresh, previous, next, revoke),
                        table);
        load();
    }

    private void load() {
        if (closed || busy) return;
        busy = true;
        refresh.setDisable(true);
        long request = generation.incrementAndGet();
        api.v2Read(
                        "/incidents/"
                                + encode(incident.id())
                                + "/accounts/"
                                + encode(account.id())
                                + "/sessions?page="
                                + page
                                + "&size=50")
                .whenComplete(
                        (data, failure) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed || request != generation.get()) return;
                                            busy = false;
                                            refresh.setDisable(false);
                                            if (failure != null) {
                                                state.setText(
                                                        "Danh sách phiên chưa khả dụng: "
                                                                + com.flarefitness.monitor
                                                                        .controller
                                                                        .DashboardController
                                                                        .message(failure));
                                                return;
                                            }
                                            var items = new ArrayList<JsonNode>();
                                            data.path("content").forEach(items::add);
                                            responseEnabled =
                                                    data.path("response_enabled").asBoolean();
                                            sourceSessionId=data.path("source_session_id").asText("");
                                            revoke.setText(sourceSessionId.isBlank()?"Thu hồi phiên đã chọn":"Thu hồi phiên nguồn");
                                            table.getItems().setAll(items);
                                            if(!sourceSessionId.isBlank())items.stream().filter(row->sourceSessionId.equals(row.path("id").asText())).findFirst().ifPresent(table.getSelectionModel()::select);
                                            previous.setDisable(page == 0);
                                            next.setDisable(!data.path("has_next").asBoolean());
                                            state.setText(
                                                    responseEnabled
                                                            ? "Các phiên được ghi nhận · Page "
                                                                    + (page + 1)
                                                            : "Registry đang ở chế độ ghi nhận/chưa"
                                                                  + " bật thu hồi từng phiên.");
                                        }));
    }

    private static String encode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    @Override
    public void close() {
        closed = true;
        generation.incrementAndGet();
    }
}
