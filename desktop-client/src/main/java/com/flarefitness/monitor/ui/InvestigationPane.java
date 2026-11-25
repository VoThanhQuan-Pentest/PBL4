package com.flarefitness.monitor.ui;

import static com.flarefitness.monitor.ui.V2PaneSupport.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;

import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;

import java.util.*;
import java.util.function.Consumer;

public final class InvestigationPane extends VBox implements AutoCloseable {
    private final SiemApiClient api;
    private final String incident;
    private final Consumer<String> open;
    private final Label state = label("Đang tải bằng chứng được giữ…");
    private final VBox evidence = new VBox(6);
    private final ComboBox<JsonNode> groups = new ComboBox<>();
    private final Button refresh = new Button("Làm mới điều tra");
    private boolean closed, busy;
    private long generation;
    private int groupPage;
    private final Button previousGroups = new Button("← Nhóm trước"),
            nextGroups = new Button("Nhóm sau →");

    public InvestigationPane(SiemApiClient api, String incident, Consumer<String> open) {
        super(8);
        this.api = api;
        this.incident = incident;
        this.open = open;
        setId("investigation-v2");
        groups.setPromptText("Nhóm điều tra");
        groups.setConverter(
                new javafx.util.StringConverter<>() {
                    public String toString(JsonNode value) {
                        return value == null ? "" : text(value, "name");
                    }

                    public JsonNode fromString(String value) {
                        return null;
                    }
                });
        Button create = new Button("Tạo nhóm"),
                link = new Button("Liên kết ca"),
                unlink = new Button("Gỡ liên kết");
        create.setOnAction(
                e -> {
                    var name = new TextInputDialog();
                    name.setHeaderText("Tên nhóm điều tra (tối đa 120 ký tự)");
                    String title = name.showAndWait().orElse("").trim();
                    if (title.isEmpty() || title.length() > 120) return;
                    String why = reason("Tạo nhóm điều tra");
                    if (why == null) return;
                    result(
                            api.v2Write(
                                    "/groups",
                                    Map.of(
                                            "name",
                                            title,
                                            "reason",
                                            why,
                                            "request_id",
                                            UUID.randomUUID().toString())),
                            state,
                            value -> {
                                state.setText("Nhóm đã tạo. Chọn nhóm và liên kết ca nếu cần.");
                                load();
                            });
                });
        previousGroups.setOnAction(
                e -> {
                    if (groupPage > 0) {
                        groupPage--;
                        load();
                    }
                });
        nextGroups.setOnAction(
                e -> {
                    groupPage++;
                    load();
                });
        link.setOnAction(e -> membership("LINK"));
        unlink.setOnAction(e -> membership("UNLINK"));
        refresh.setOnAction(e -> load());
        getChildren()
                .addAll(
                        state,
                        new FlowPane(
                                8,
                                8,
                                refresh,
                                groups,
                                previousGroups,
                                nextGroups,
                                create,
                                link,
                                unlink),
                        label(
                                "Nhóm chỉ liên kết các incident; nhận/đóng ca và thao tác tài khoản"
                                        + " vẫn thực hiện trên chính incident."),
                        evidence);
        load();
    }

    private void membership(String action) {
        var group = groups.getValue();
        if (group == null) {
            state.setText("Chọn nhóm điều tra.");
            return;
        }
        String why = reason(action.equals("LINK") ? "Liên kết ca với nhóm" : "Gỡ liên kết ca");
        if (why == null) return;
        result(
                api.v2Write(
                        "/groups/" + text(group, "id") + "/members",
                        Map.of(
                                "expected_version",
                                group.path("version").asLong(),
                                "incident_id",
                                incident,
                                "action",
                                action,
                                "reason",
                                why,
                                "request_id",
                                UUID.randomUUID().toString())),
                state,
                value -> load());
    }

    private void load() {
        if (closed || busy) return;
        busy = true;
        refresh.setDisable(true);
        long request = ++generation;
        api.v2Read("/incidents/" + incident + "/investigation")
                .thenCombine(
                        api.v2Read("/groups?page=" + groupPage + "&size=100"),
                        (detail, list) -> List.of(detail, list))
                .whenComplete(
                        (data, failure) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed || request != generation) return;
                                            busy = false;
                                            refresh.setDisable(false);
                                            if (failure != null) {
                                                state.setText(
                                                        "Điều tra mở rộng chưa khả dụng: "
                                                                + com.flarefitness.monitor
                                                                        .controller
                                                                        .DashboardController
                                                                        .message(failure));
                                                return;
                                            }
                                            previousGroups.setDisable(groupPage == 0);
                                            nextGroups.setDisable(
                                                    !data.getLast().path("has_next").asBoolean());
                                            var detail = data.getFirst();
                                            var options = new ArrayList<JsonNode>();
                                            data.getLast().path("content").forEach(options::add);
                                            String selected =
                                                    groups.getValue() == null
                                                            ? null
                                                            : text(groups.getValue(), "id");
                                            groups.getItems().setAll(options);
                                            if (selected != null)
                                                options.stream()
                                                        .filter(g -> selected.equals(text(g, "id")))
                                                        .findFirst()
                                                        .ifPresent(groups::setValue);
                                            evidence.getChildren().clear();
                                            String previous = text(detail, "previous_incident_id");
                                            if (!previous.equals("—")) {
                                                Button previousCase = new Button("Xem ca trước · " + IncidentPresentation.shortId(previous));
                                                previousCase.setOnAction(
                                                        e -> open.accept(previous));
                                                evidence.getChildren().add(previousCase);
                                            }
                                            state.setText(
                                                    "Bằng chứng lưu giữ: "
                                                            + text(detail, "evidence_status")
                                                            + " · "
                                                            + Math.min(
                                                                    10,
                                                                    detail.path("snapshots").size())
                                                            + " / "
                                                            + detail.path("snapshots").size()
                                                            + " snapshot đã tải"
                                                            + (detail.path("has_more_snapshots")
                                                                            .asBoolean()
                                                                    ? " · bằng chứng bị giới hạn"
                                                                            + " trong trang này"
                                                                    : ""));
                                            for (var group : detail.path("groups")) {
                                                var members = new FlowPane(8, 8);
                                                for (var member : group.path("incident_ids")) {
                                                    String target = member.asText();
                                                    var button =
                                                            new Button(
                                                                    target.equals(incident)
                                                                            ? "Ca hiện tại"
                                                                            : IncidentPresentation.shortId(target));
                                                    button.setDisable(target.equals(incident));
                                                    button.setOnAction(e -> open.accept(target));
                                                    members.getChildren().add(button);
                                                }
                                                var related =
                                                        new TitledPane(
                                                                "Nhóm: "
                                                                        + text(group, "name")
                                                                        + " · "
                                                                        + group.path("incident_ids")
                                                                                .size()
                                                                        + " incident",
                                                                members);
                                                related.setExpanded(false);
                                                evidence.getChildren().add(related);
                                                if (options.stream()
                                                        .noneMatch(
                                                                g ->
                                                                        text(g, "id")
                                                                                .equals(
                                                                                        text(
                                                                                                group,
                                                                                                "id"))))
                                                    groups.getItems().add(group);
                                            }
                                            int displayed = 0;
                                            for (var snapshot : detail.path("snapshots")) {
                                                if (displayed++ >= 10) break;
                                                var body = snapshot.path("content");
                                                var detection = body.path("detection");
                                                String text =
                                                        text(snapshot, "kind")
                                                                + " · "
                                                                + time(snapshot, "captured_at")
                                                                + " UTC+7 · "
                                                                + text(snapshot, "source_status")
                                                                + (snapshot.path("truncated")
                                                                                .asBoolean()
                                                                        ? " · mẫu giới hạn"
                                                                        : "");
                                                if (!detection.isMissingNode())
                                                    text +=
                                                            "\nRule: "
                                                                    + IncidentPresentation.ruleName(text(body, "rule_id"))
                                                                    + " · Revision: "
                                                                    + text(detection, "revision")
                                                                    + "\nCửa sổ: "
                                                                    + text(detection, "window")
                                                                    + " · Ngưỡng: "
                                                                    + text(detection, "threshold")
                                                                    + " · Ghi nhận: "
                                                                    + text(
                                                                            detection,
                                                                            "observed_count");
                                                var summary = label(text);
                                                summary.setTooltip(
                                                        new Tooltip(
                                                                "Mã toàn vẹn: "
                                                                        + text(
                                                                                snapshot,
                                                                                "checksum")));
                                                evidence.getChildren().add(summary);
                                            }
                                            if (detail.path("snapshots").size() == 0)
                                                evidence.getChildren()
                                                        .add(
                                                                label(
                                                                        "Chưa có snapshot; không"
                                                                            + " suy diễn lại bằng"
                                                                            + " chứng từ log đã"
                                                                            + " mất."));
                                        }));
    }

    @Override
    public void close() {
        closed = true;
        generation++;
    }
}
