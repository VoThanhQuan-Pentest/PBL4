package com.flarefitness.monitor.ui;

import static com.flarefitness.monitor.ui.V2PaneSupport.column;
import static com.flarefitness.monitor.ui.V2PaneSupport.text;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.controller.DashboardController;

import java.util.ArrayList;
import java.util.concurrent.CompletableFuture;

import javafx.application.Platform;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

/** Read-only list of the current owned ELK rules. */
public final class RuleWorkbenchPane extends VBox implements AutoCloseable {
    private final SiemApiClient api;
    private final TableView<JsonNode> catalog = new TableView<>();
    private final Label feedback = new Label();
    private boolean closed;
    private CompletableFuture<?> request;

    public RuleWorkbenchPane(SiemApiClient api) {
        super(8);
        this.api = api;
        setId("rule-workbench");
        catalog.setId("elk-rule-list");
        catalog.getStyleClass().add("soc-cell-grid");
        catalog.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        catalog.getColumns().add(column("Rule", 320, row -> IncidentPresentation.ruleName(text(row, "rule_id"))));
        catalog.getColumns().add(column("Giải thích", 430, row -> IncidentPresentation.ruleDescription(text(row, "rule_id"))));
        catalog.getColumns().add(column("Version", 100, row -> text(row, "version")));
        catalog.getColumns().add(column("Trạng thái xác nhận", 180, row -> text(row, "state")));
        catalog.setPlaceholder(new Label("Đang tải danh sách rules…"));
        feedback.getStyleClass().add("stale-banner");
        feedback.setVisible(false);
        feedback.setManaged(false);
        VBox.setVgrow(catalog, Priority.ALWAYS);
        getChildren().addAll(catalog, feedback);
        refresh();
    }

    public CompletableFuture<?> refresh() {
        if (closed) return CompletableFuture.completedFuture(null);
        if (request != null && !request.isDone()) return request;
        request = api.v2Read("/rules").whenComplete((data, error) ->
                Platform.runLater(() -> {
                    if (closed) return;
                    if (error != null) {
                        feedback.setText("Không tải được rules: " + DashboardController.message(error));
                        feedback.setManaged(true);
                        feedback.setVisible(true);
                        return;
                    }
                    var rows = new ArrayList<JsonNode>();
                    data.forEach(rows::add);
                    catalog.getItems().setAll(rows);
                    catalog.setPlaceholder(new Label("Chưa có rule ELK."));
                    feedback.setVisible(false);
                    feedback.setManaged(false);
                }));
        return request;
    }

    @Override
    public void close() {
        closed = true;
        if (request != null) request.cancel(true);
    }
}
