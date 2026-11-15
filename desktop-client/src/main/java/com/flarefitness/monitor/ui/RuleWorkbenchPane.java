package com.flarefitness.monitor.ui;

import static com.flarefitness.monitor.ui.V2PaneSupport.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;

import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;

import java.time.*;
import java.util.*;

public final class RuleWorkbenchPane extends VBox implements AutoCloseable {
    private final SiemApiClient api;
    private final AutomationPane automation;
    private final TextField cardinality=new TextField();
    private final Button adopt=new Button("Dùng template đã nâng cấp");
    private final Label state = label("Đang tải các rule ELK…");
    private final TableView<JsonNode> catalog = new TableView<>(),
            revisions = new TableView<>(),
            jobs = new TableView<>();
    private final TextField threshold = new TextField(),
            window = new TextField(),
            range = new TextField("60"),
            reason = new TextField();
    private final ComboBox<String> severity = new ComboBox<>();
    private final CheckBox enabled = new CheckBox("Bật rule");
    private final TextArea ips = new TextArea(),
            paths = new TextArea(),
            definition = new TextArea();
    private final Button refresh = new Button("Làm mới"),
            observe = new Button("Đối chiếu ELK"),
            save = new Button("Lưu bản nháp"),
            preview = new Button("Preview"),
            publish = new Button("Phát hành"),
            restore = new Button("Khôi phục thành bản nháp"),
            reconcile = new Button("Đối chiếu phát hành chưa rõ");
    private boolean closed, busy, publisherConfigured;
    private java.util.concurrent.CompletableFuture<?> jobRefresh;
    private long generation;

    public RuleWorkbenchPane(SiemApiClient api) {
        super(10);
        getStyleClass().add("panel");
        this.api = api;
        automation=new AutomationPane(api);
        setId("rule-workbench");
        catalog.getColumns().add(column("Rule", 260, n -> text(n, "name")));
        catalog.getColumns().add(column("Version", 80, n -> text(n, "version")));
        catalog.getColumns().add(column("Trạng thái xác nhận", 170, n -> text(n, "state")));
        catalog.setPrefHeight(210);
        revisions.getColumns().add(column("Revision", 300, n -> text(n, "id")));
        revisions.getColumns().add(column("Thời gian · UTC+7", 210, n -> time(n, "created_at")));
        revisions.getColumns().add(column("Lý do", 350, n -> text(n, "reason")));
        revisions.setPrefHeight(160);
        jobs.getColumns().add(column("Tác vụ", 110, n -> text(n, "action")));
        jobs.getColumns().add(column("Trạng thái", 130, n -> text(n, "state")));
        jobs.getColumns()
                .add(
                        column(
                                "Chi tiết",
                                260,
                                n ->
                                        n.path("error_code").isTextual()
                                                ? text(n, "error_code")
                                                : n.path("result").path("complete").asBoolean()
                                                        ? "Preview hoàn tất · "
                                                                + n.path("result")
                                                                        .path("range_minutes")
                                                                        .asInt()
                                                                + " phút · "
                                                                + n.path("result")
                                                                        .path("chunks")
                                                                        .asInt()
                                                                + " lượt"
                                                        : n.path("result")
                                                                        .path("verified")
                                                                        .asBoolean()
                                                                ? "Đã đọc lại cấu hình ELK"
                                                                : "—"));
        jobs.getColumns().add(column("Thời gian · UTC+7", 210, n -> time(n, "created_at")));
        jobs.setPrefHeight(150);
        threshold.setPromptText("Ngưỡng 1–10000");
        window.setPromptText("Cửa sổ 1–60 phút");
        range.setPromptText("Khoảng preview 1–1440 phút");
        reason.setPromptText("Lý do 10–2000 ký tự");
        severity.getItems().addAll("LOW", "MEDIUM", "HIGH", "URGENT");
        severity.setValue("MEDIUM");
        ips.setPromptText("Ngoại lệ IP/CIDR, mỗi dòng một giá trị");
        paths.setPromptText("Ngoại lệ đường dẫn chính xác, mỗi dòng một giá trị");
        ips.setPrefRowCount(2);
        paths.setPrefRowCount(2);
        definition.setEditable(false);
        definition.setPrefRowCount(7);
        definition.setWrapText(true);
        refresh.setOnAction(e -> load());
        catalog.getSelectionModel()
                .selectedItemProperty()
                .addListener(
                        (o, old, row) -> {
                            if (row != null) {
                                populate(
                                        row.path("active_definition").isObject()
                                                ? row.path("active_definition")
                                                : row.path("template"));
                                loadDetails();
                            }
                        });
        revisions
                .getSelectionModel()
                .selectedItemProperty()
                .addListener(
                        (o, old, row) -> {
                            if (row != null) {
                                populate(row.path("definition"));
                                definition.setText(row.path("definition").toPrettyString());
                            }
                        });
        observe.setOnAction(
                e -> {
                    var row = selected();
                    if (row == null) return;
                    var body = mutation(row);
                    if (body == null) return;
                    run(
                            api.v2Write("/rules/" + text(row, "rule_id") + "/refresh", body),
                            "Đã đối chiếu cấu hình đang chạy.");
                });
        save.setOnAction(e -> draft());
        adopt.setOnAction(e->{var row=selected();if(row==null)return;var input=mutation(row);if(input!=null)run(api.v2Write("/rules/"+text(row,"rule_id")+"/adopt-template",input),"Đã tạo revision template; cần preview rồi phát hành.");});
        preview.setOnAction(e -> job("preview"));
        publish.setOnAction(e -> job("publish"));
        restore.setOnAction(
                e -> {
                    JsonNode row = selected(),
                            rev = revisions.getSelectionModel().getSelectedItem();
                    if (row == null || rev == null) return;
                    var body = mutation(row);
                    if (body != null)
                        run(
                                api.v2Write(
                                        "/rules/revisions/" + text(rev, "id") + "/restore", body),
                                "Đã tạo bản nháp từ revision cũ; cần preview trước khi phát hành.");
                });
        reconcile.setOnAction(
                e -> {
                    JsonNode row = selected(), job = jobs.getSelectionModel().getSelectedItem();
                    if (row == null || job == null || !text(job, "state").equals("UNKNOWN")) {
                        state.setText("Chọn tác vụ phát hành có trạng thái UNKNOWN.");
                        return;
                    }
                    var body = mutation(row);
                    if (body != null)
                        run(
                                api.v2Write("/rules/jobs/" + text(job, "id") + "/reconcile", body),
                                "Đã yêu cầu đọc lại trạng thái ELK trước khi thử áp dụng.");
                });
        var editor =
                new VBox(
                        8,
                        new FlowPane(
                                8,
                                8,
                                new VBox(4, label("Ngưỡng (lượt)"), threshold),
                                new VBox(4, label("Cửa sổ (phút)"), window),
                                new VBox(4,label("Số giá trị khác nhau"),cardinality),
                                new VBox(4, label("Mức độ"), severity),
                                enabled),
                        ips,
                        paths,
                        reason,
                        new FlowPane(
                                8,
                                8,
                                observe,
                                save, adopt,
                                new VBox(4, label("Preview (phút)"), range),
                                preview,
                                publish,
                                restore,
                                reconcile),
                        definition);
        getChildren()
                .addAll(
                        label("Rules ELK · profile Demo · tự động chỉ khi SOC bật có thời hạn"),
                        automation,
                        state,
                        refresh,
                        catalog,
                        editor,
                        label("100 revision gần nhất"),
                        revisions,
                        label("100 tác vụ gần nhất · Refresh để đọc trạng thái worker"),
                        jobs);
        load();
    }

    private JsonNode selected() {
        return catalog.getSelectionModel().getSelectedItem();
    }

    private Map<String, Object> mutation(JsonNode row) {
        String why = reason.getText().trim();
        if (why.length() < 10 || why.length() > 2000) {
            state.setText("Nhập lý do 10–2000 ký tự.");
            return null;
        }
        return new LinkedHashMap<>(
                Map.of(
                        "expected_version",
                        row.path("version").asLong(),
                        "request_id",
                        UUID.randomUUID().toString(),
                        "reason",
                        why));
    }

    static String windowMinutes(String value) {
        var match = java.util.regex.Pattern.compile("^now-([0-9]{1,4})([mh])$").matcher(value);
        if (!match.matches()) return "";
        int minutes = Integer.parseInt(match.group(1)) * (match.group(2).equals("h") ? 60 : 1);
        return minutes >= 1 && minutes <= 60 ? Integer.toString(minutes) : "";
    }

    private void populate(JsonNode n) {
        var distinct=n.path("threshold").path("cardinality");cardinality.setDisable(distinct.size()!=1);cardinality.setText(distinct.size()==1?distinct.path(0).path("value").asText():"");
        threshold.setText(
                n.path("threshold").has("value") ? n.path("threshold").path("value").asText() : "");
        threshold.setDisable(!n.path("threshold").has("value"));
        window.setText(windowMinutes(n.path("from").asText("")));
        String level = n.path("severity").asText("medium");
        severity.setValue(level.equals("critical") ? "URGENT" : level.toUpperCase(Locale.ROOT));
        enabled.setSelected(n.path("enabled").asBoolean());
        var addresses = new ArrayList<String>();
        var exclusions = new ArrayList<String>();
        for (var f : n.path("filters"))
            for (var clause : f.path("bool").path("must_not")) {
                var term = clause.path("term");
                if (term.has("source.ip")) addresses.add(term.path("source.ip").asText());
                if (term.has("url.path")) exclusions.add(term.path("url.path").asText());
            }
        ips.setText(String.join("\n", addresses));
        paths.setText(String.join("\n", exclusions));
    }

    private void draft() {
        var row = selected();
        if (row == null) return;
        var body = mutation(row);
        if (body == null) return;
        try {
            if (!threshold.getText().isBlank())
                body.put("threshold", Integer.parseInt(threshold.getText().trim()));
            if(!cardinality.getText().isBlank())body.put("cardinality",Integer.parseInt(cardinality.getText().trim()));
            body.put("window_minutes", Integer.parseInt(window.getText().trim()));
        } catch (NumberFormatException e) {
            state.setText("Ngưỡng và cửa sổ phải là số nguyên.");
            return;
        }
        body.put("severity", severity.getValue());
        body.put("enabled", enabled.isSelected());
        body.put(
                "excluded_ips",
                ips.getText().lines().map(String::trim).filter(x -> !x.isBlank()).toList());
        body.put(
                "excluded_paths",
                paths.getText().lines().map(String::trim).filter(x -> !x.isBlank()).toList());
        run(
                api.v2Write("/rules/" + text(row, "rule_id") + "/drafts", body),
                "Bản nháp được lưu; rule đang chạy chưa thay đổi.");
    }

    private void job(String action) {
        JsonNode row = selected(), revision = revisions.getSelectionModel().getSelectedItem();
        if (row == null || revision == null) {
            state.setText("Chọn revision.");
            return;
        }
        var body = mutation(row);
        if (body == null) return;
        if (action.equals("preview")) {
            try {
                body.put("range_minutes", Integer.parseInt(range.getText().trim()));
            } catch (NumberFormatException e) {
                state.setText("Khoảng preview phải là số phút.");
                return;
            }
            body.put("timeframe_end", LocalDateTime.now(ZoneOffset.UTC).withNano(0).toString());
        } else if (!confirm(
                "Phát hành revision đã chọn cho "
                        + text(row, "name")
                        + "? Backend sẽ kiểm tra preview, cấu hình lệch và đọc lại sau áp dụng."))
            return;
        run(
                api.v2Write("/rules/revisions/" + text(revision, "id") + "/" + action, body),
                "Đã xếp tác vụ. Refresh để xem kết quả thực thi.");
    }

    private void run(java.util.concurrent.CompletableFuture<JsonNode> work, String success) {
        if (closed) return;
        setBusy(true);
        work.whenComplete(
                (value, failure) ->
                        Platform.runLater(
                                () -> {
                                    if (closed) return;
                                    setBusy(false);
                                    if (failure != null)
                                        state.setText(
                                                com.flarefitness.monitor.controller
                                                        .DashboardController.message(failure));
                                    else {
                                        state.setText(success);
                                        load();
                                    }
                                }));
    }

    private void setBusy(boolean value) {
        busy = value;
        for (Button button : List.of(refresh, observe, save, adopt, preview, publish, restore, reconcile))
            button.setDisable(value);
        for (Button button : List.of(observe, preview, publish, reconcile))
            button.setDisable(value || !publisherConfigured);
    }

    private void load() {
        if (closed || busy) return;
        setBusy(true);
        long request = ++generation;
        String previous = selected() == null ? null : text(selected(), "rule_id");
        api.v2Read("/rules").thenCombine(api.v2Read("/rules/retired").exceptionally(ignored->null),(main,old)->{
                    if(old!=null&&old.path("exists").asBoolean()&&main instanceof com.fasterxml.jackson.databind.node.ArrayNode list)list.add(old.path("catalog"));return main;
                })
                .whenComplete(
                        (data, failure) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed || request != generation) return;
                                            setBusy(false);
                                            if (failure != null) {
                                                state.setText(
                                                        "Workbench chưa khả dụng: "
                                                                + com.flarefitness.monitor
                                                                        .controller
                                                                        .DashboardController
                                                                        .message(failure));
                                                return;
                                            }
                                            var rows = new ArrayList<JsonNode>();
                                            data.forEach(rows::add);
                                            catalog.getItems().setAll(rows);
                                            publisherConfigured =
                                                    rows.stream()
                                                            .anyMatch(
                                                                    r ->
                                                                            r.path(
                                                                                            "publisher_enabled")
                                                                                    .asBoolean());
                                            setBusy(false);
                                            rows.stream()
                                                    .filter(
                                                            r ->
                                                                    Objects.equals(
                                                                            previous,
                                                                            text(r, "rule_id")))
                                                    .findFirst()
                                                    .ifPresentOrElse(
                                                            r ->
                                                                    catalog.getSelectionModel()
                                                                            .select(r),
                                                            () ->
                                                                    catalog.getSelectionModel()
                                                                            .selectFirst());
                                            state.setText(
                                                    rows.stream()
                                                                    .anyMatch(
                                                                            r ->
                                                                                    r.path(
                                                                                                    "publisher_enabled")
                                                                                            .asBoolean())
                                                            ? "Publisher đã cấu hình. Trạng thái"
                                                                  + " APPLIED là lần đối chiếu gần"
                                                                  + " nhất."
                                                            : "Publisher đang tắt; có thể lưu bản"
                                                                    + " nháp, chưa thể preview/phát"
                                                                    + " hành.");
                                        }));
    }

    private void loadDetails() {
        var row = selected();
        if (row == null || closed) return;
        String id = text(row, "rule_id");
        long request = ++generation;
        api.v2Read("/rules/" + id + "/revisions")
                .thenCombine(api.v2Read("/rules/" + id + "/jobs"), List::of)
                .whenComplete(
                        (data, failure) ->
                                Platform.runLater(
                                        () -> {
                                            if (closed
                                                    || request != generation
                                                    || selected() == null
                                                    || !id.equals(text(selected(), "rule_id")))
                                                return;
                                            if (failure != null) {
                                                state.setText(
                                                        com.flarefitness.monitor.controller
                                                                .DashboardController.message(
                                                                failure));
                                                return;
                                            }
                                            var r = new ArrayList<JsonNode>();
                                            data.getFirst().forEach(r::add);
                                            revisions.getItems().setAll(r);
                                            revisions.getSelectionModel().selectFirst();
                                            var j = new ArrayList<JsonNode>();
                                            data.getLast().forEach(j::add);
                                            jobs.getItems().setAll(j);
                                        }));
    }

    public java.util.concurrent.CompletableFuture<?> refreshJobsOnly() {
        var row=selected();
        if(closed||row==null)return java.util.concurrent.CompletableFuture.completedFuture(null);
        if(jobRefresh!=null&&!jobRefresh.isDone())return jobRefresh;
        String id=text(row,"rule_id");
        jobRefresh=api.v2Read("/rules/"+id+"/jobs").thenAccept(data->Platform.runLater(()-> {
            if(closed||selected()==null||!id.equals(text(selected(),"rule_id")))return;
            var next=new ArrayList<JsonNode>();data.forEach(next::add);
            if(!jobs.getItems().equals(next)) {
                jobs.getItems().setAll(next);
                state.setText("Trạng thái tác vụ đã cập nhật. Làm mới catalog trước khi gửi thay đổi cấu hình.");
            }
        }));
        return jobRefresh;
    }

    @Override
    public void close() {
        automation.close();
        closed = true;
        generation++;
    }
}
