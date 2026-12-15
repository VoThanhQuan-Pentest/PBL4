package com.flarefitness.monitor.ui;

import com.flarefitness.monitor.model.SiemModels;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.function.Consumer;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.geometry.Pos;
import javafx.scene.chart.*;
import javafx.scene.control.*;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;

/** Operational overview: actionable queue first; distributions retain every category. */
public class OverviewPane extends VBox {
    private static final DateTimeFormatter TREND_TIME = DateTimeFormatter.ofPattern("dd/MM HH:mm")
            .withZone(ZoneId.of("Asia/Ho_Chi_Minh"));
    private final Label staleLabel=new Label();
    private final Label open=value(),high=value(),queueMetric=value(),pending=value();
    private final Label queueMetricCaption = new Label("Ca mở ở L2");
    private final TableView<SiemModels.Incident> priorityTable=new TableView<>();
    private final Map<String,SiemModels.InvestigationQueueEntry> evidence=new HashMap<>();
    private final VBox severity=new VBox(8),origin=new VBox(8);
    private final BarChart<String,Number> trend=new BarChart<>(new CategoryAxis(),new NumberAxis());
    private final Label trendEmpty = new Label("Chưa có dữ liệu theo giờ");
    private final BorderPane trendTimes = new BorderPane();
    private final Consumer<ChartFilter> onFilter;
    private int hours = 24;
    private List<SiemModels.InvestigationTrend> lastTrend = List.of();
    private Map<String, Long> lastSeverity = Map.of();
    private Map<String, Long> lastOrigin = Map.of();
    private boolean hasMetrics;
    public OverviewPane(Consumer<ChartFilter> onFilter, Consumer<SiemModels.Incident> onIncident,
                        Runnable onOpenQueue, Runnable onRangeChanged) {
        super(16);
        this.onFilter = onFilter;
        getStyleClass().add("overview-pane");
        staleLabel.getStyleClass().add("stale-banner");staleLabel.setManaged(false);staleLabel.setVisible(false);
        staleLabel.setWrapText(true);
        GridPane metrics = new GridPane();
        metrics.setHgap(14);
        for (int index = 0; index < 4; index++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(25);
            column.setFillWidth(true);
            metrics.getColumnConstraints().add(column);
        }
        metrics.addRow(0,
                card(new Label("Ca đang mở"), open, SocIcon.QUEUE, "mint"),
                card(new Label("Cao / khẩn cấp"), high, SocIcon.ALERT, "rose"),
                card(queueMetricCaption, queueMetric, SocIcon.LAYERS, "violet"),
                card(new Label("Phản ứng chờ / lỗi"), pending, SocIcon.PULSE, "amber"));
        priorityTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        priorityTable.setPrefHeight(224);
        priorityTable.setFixedCellSize(43);
        priorityTable.getStyleClass().add("inset-table");
        var severityColumn = column("Mức độ", 90, SiemModels.Incident::severity);
        severityColumn.getStyleClass().add("severity-column");
        priorityTable.getColumns().add(severityColumn);
        priorityTable.getColumns().add(column("Tình huống",320,item->{var view=evidence.get(item.id());return view==null?IncidentPresentation.scenario(item):IncidentPresentation.scenario(item,view.observed(),view.sourceStatus());}));
        priorityTable.getColumns().add(column("IP nguồn",140,SiemModels.Incident::sourceIp));priorityTable.getColumns().add(column("Trạng thái",130,SiemModels.Incident::status));
        priorityTable.getColumns().add(column("Người nhận",180,IncidentPresentation::assignee));
        priorityTable.getColumns().add(column("Thời gian xảy ra",150,item->{var view=evidence.get(item.id());return IncidentPresentation.occurredAt(item,view!=null&&"AVAILABLE".equals(view.sourceStatus())?view.firstObservedAt():null);}));
        priorityTable.setPlaceholder(new Label("Không có ca mở trong hàng đợi này."));
        priorityTable.setRowFactory(table -> {
            TableRow<SiemModels.Incident> row = new TableRow<>();
            row.itemProperty().addListener((observable, old, incident) -> row.pseudoClassStateChanged(
                    javafx.css.PseudoClass.getPseudoClass("priority-high"), incident != null
                            && ("URGENT".equals(incident.severity()) || "HIGH".equals(incident.severity()))));
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) onIncident.accept(row.getItem());
            });
            return row;
        });
        priorityTable.setOnKeyPressed(e->{if(e.getCode()==KeyCode.ENTER&&priorityTable.getSelectionModel().getSelectedItem()!=null){onIncident.accept(priorityTable.getSelectionModel().getSelectedItem());e.consume();}});

        Button queue = new Button("Mở hàng đợi", SocIcon.ARROW.glyph(14));
        queue.getStyleClass().add("link-button");
        queue.setContentDisplay(ContentDisplay.RIGHT);
        queue.setOnAction(event -> onOpenQueue.run());
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox priorityHeader = new HBox(8, heading("Ca cần xử lý trước"), spacer, queue);
        priorityHeader.setAlignment(Pos.CENTER_LEFT);
        priorityHeader.getStyleClass().add("panel-heading");
        VBox priority = new VBox(priorityHeader, priorityTable);
        priority.getStyleClass().add("workspace-panel");

        trend.setAnimated(false);
        trend.setLegendVisible(false);
        trend.setVerticalGridLinesVisible(false);
        trend.setHorizontalZeroLineVisible(false);
        trend.setVerticalZeroLineVisible(false);
        trend.setCategoryGap(6);
        trend.setBarGap(0);
        trend.setMinWidth(0);
        trend.setPrefHeight(213);
        trend.getXAxis().setTickMarkVisible(false);
        NumberAxis volume = (NumberAxis) trend.getYAxis();
        volume.setAutoRanging(false);
        volume.setUpperBound(5);
        volume.setTickUnit(1);
        volume.setMinorTickVisible(false);
        trend.setOpacity(.3);
        trend.setAccessibleText("Số ca ghi nhận theo giờ Việt Nam");
        trendEmpty.getStyleClass().add("chart-empty");
        trendEmpty.setMouseTransparent(true);
        trendTimes.getStyleClass().add("chart-time-axis");
        trendTimes.setManaged(false);
        trendTimes.setVisible(false);
        VBox trendPanel = panel("Ca ghi nhận theo giờ",
                new VBox(5, caption("Giờ Việt Nam"), new StackPane(trend, trendEmpty), trendTimes));
        VBox distributionPanel = panel("Phân bổ trong khoảng",
                new VBox(10, caption("Mức độ"), severity, new Separator(), caption("Nguồn phát hiện"), origin));
        GridPane analytics = new GridPane();
        analytics.setHgap(14);
        ColumnConstraints wide = new ColumnConstraints();
        wide.setPercentWidth(61);
        ColumnConstraints compact = new ColumnConstraints();
        compact.setPercentWidth(39);
        analytics.getColumnConstraints().addAll(wide, compact);
        analytics.addRow(0, trendPanel, distributionPanel);

        distribution(severity, Map.of(), "severity");
        distribution(origin, Map.of(), "origin");
        getChildren().addAll(rangePicker(onRangeChanged), staleLabel, metrics, priority, analytics);
    }

    private HBox rangePicker(Runnable onRangeChanged) {
        HBox options = new HBox(2);
        options.getStyleClass().add("range-picker");
        ToggleGroup group = new ToggleGroup();
        for (RangeOption option : List.of(new RangeOption("1 giờ", 1), new RangeOption("24 giờ", 24),
                new RangeOption("7 ngày", 168))) {
            ToggleButton toggle = new ToggleButton(option.label());
            toggle.getStyleClass().add("range-option");
            toggle.setUserData(option.hours());
            toggle.setToggleGroup(group);
            toggle.setSelected(option.hours() == hours);
            toggle.setOnAction(event -> {
                if (group.getSelectedToggle() == null) toggle.setSelected(true);
            });
            options.getChildren().add(toggle);
        }
        group.selectedToggleProperty().addListener((observable, previous, selected) -> {
            if (selected != null && (int) selected.getUserData() != hours) {
                hours = (int) selected.getUserData();
                onRangeChanged.run();
            }
        });
        HBox toolbar = new HBox(10, caption("Khoảng thời gian"), options);
        toolbar.setAlignment(Pos.CENTER_RIGHT);
        return toolbar;
    }

    public int selectedHours() { return hours; }
    public void update(SiemModels.DashboardSummary summary,List<SiemModels.Incident> priority) {
        if (!hasMetrics) {
            long openInRange = summary.byStatus().entrySet().stream().filter(entry -> !"CLOSED".equals(entry.getKey()))
                    .mapToLong(Map.Entry::getValue).sum();
            open.setText(Long.toString(openInRange));
        }
        if (!lastSeverity.equals(summary.bySeverity())) {
            lastSeverity = summary.bySeverity();
            distribution(severity, lastSeverity, "severity");
        }
        Map<String, Long> byOrigin = summary.byOrigin() == null ? Map.of() : summary.byOrigin();
        if (!lastOrigin.equals(byOrigin)) {
            lastOrigin = byOrigin;
            distribution(origin, lastOrigin, "origin");
        }
        var ranked = priority.stream().filter(incident -> !"CLOSED".equals(incident.status())).limit(10).toList();
        var comparator = priorityTable.getComparator();
        var rows = comparator == null ? ranked : ranked.stream().sorted(comparator).toList();
        if (!priorityTable.getItems().equals(rows)) {
            var selected = priorityTable.getSelectionModel().getSelectedItem();
            evidence.keySet().retainAll(rows.stream().map(SiemModels.Incident::id).toList());
            priorityTable.getItems().setAll(rows);
            if (selected != null) {
                var restored = rows.stream().filter(incident -> incident.id().equals(selected.id())).findFirst();
                if (restored.isPresent()) priorityTable.getSelectionModel().select(restored.get());
                else priorityTable.getSelectionModel().clearSelection();
            }
        }
    }
    public void updateEvidence(List<SiemModels.InvestigationQueueEntry> page) {
        Map<String, SiemModels.InvestigationQueueEntry> updated = new HashMap<>();
        page.forEach(item -> updated.put(item.incident().id(), item));
        if (evidence.equals(updated)) return;
        evidence.clear();
        evidence.putAll(updated);
        priorityTable.refresh();
    }
    public void updateMetrics(SiemModels.InvestigationMetrics metrics){
        hasMetrics = true;
        open.setText(Long.toString(metrics.open()));
        high.setText(Long.toString(metrics.highOpen()));
        pending.setText(Long.toString(metrics.responsePendingFailed()));
        Long unassigned = metrics.unassignedOpen();
        queueMetricCaption.setText(unassigned == null ? "Ca mở ở L2" : "Ca chưa có người nhận");
        queueMetric.setText(Long.toString(unassigned == null ? metrics.l2Open() : unassigned));
        if (lastTrend.equals(metrics.trend())) return;
        lastTrend = metrics.trend();
        trendEmpty.setVisible(lastTrend.isEmpty());
        trend.setOpacity(lastTrend.isEmpty() ? .3 : 1);
        long peak = lastTrend.stream().mapToLong(SiemModels.InvestigationTrend::count).max().orElse(0);
        double unit = Math.max(1, Math.ceil(peak / 5.0));
        NumberAxis volume = (NumberAxis) trend.getYAxis();
        volume.setUpperBound(unit * Math.max(5, Math.ceil(peak / unit)));
        volume.setTickUnit(unit);
        XYChart.Series<String,Number> series=new XYChart.Series<>();
        for(var point:metrics.trend()){
            String label = TREND_TIME.format(LocalDateTime.parse(point.hour()).toInstant(ZoneOffset.UTC));
            XYChart.Data<String, Number> bar = new XYChart.Data<>(label, point.count());
            bar.nodeProperty().addListener((observable, old, node) -> {
                if (node != null) Tooltip.install(node, new Tooltip(label + " · " + point.count() + " ca"));
            });
            series.getData().add(bar);
        }
        boolean sparseLabels = series.getData().size() > 5;
        trend.getXAxis().setTickLabelsVisible(!sparseLabels);
        trendTimes.setManaged(sparseLabels);
        trendTimes.setVisible(sparseLabels);
        if (sparseLabels) {
            var bars = series.getData();
            trendTimes.setLeft(caption(bars.getFirst().getXValue()));
            trendTimes.setCenter(caption(bars.get(bars.size() / 2).getXValue()));
            trendTimes.setRight(caption(bars.getLast().getXValue()));
        }
        trend.getData().setAll(List.of(series));
    }
    public void showRefreshError(String message){staleLabel.setText("Chưa tải được dữ liệu mới · "+message);staleLabel.setVisible(true);staleLabel.setManaged(true);}
    public void clearRefreshError() {
        staleLabel.setVisible(false);
        staleLabel.setManaged(false);
    }
    private void distribution(VBox target, Map<String, Long> counts, String dimension) {
        target.getChildren().clear();
        long total = counts.values().stream().mapToLong(Long::longValue).sum();
        counts.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed()
                .thenComparing(Map.Entry.comparingByKey())).forEach(entry -> {
            Button name = new Button(entry.getKey() + " · " + entry.getValue());
            name.getStyleClass().add("distribution-label");
            name.setOnAction(event -> onFilter.accept(new ChartFilter(dimension, entry.getKey())));
            ProgressBar bar = new ProgressBar(total == 0 ? 0 : (double) entry.getValue() / total);
            bar.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(bar, Priority.ALWAYS);
            bar.getStyleClass().add("distribution-bar");
            if ("severity".equals(dimension)) {
                bar.getStyleClass().add("distribution-" + entry.getKey().toLowerCase(Locale.ROOT));
            }
            HBox line = new HBox(10, name, bar);
            line.setAlignment(Pos.CENTER_LEFT);
            target.getChildren().add(line);
        });
        if (total == 0) target.getChildren().add(caption("Chưa có dữ liệu"));
    }
    private static Label value(){Label label=new Label("—");label.getStyleClass().add("metric-value");return label;}
    private static VBox card(Label caption, Label value, SocIcon icon, String tone) {
        caption.setWrapText(true);
        caption.getStyleClass().add("metric-label");
        HBox head = new HBox(8, icon.tile(30, 15, "tile-" + tone), caption);
        head.setAlignment(Pos.CENTER_LEFT);
        VBox box = new VBox(8, head, value);
        box.setMinWidth(0);
        box.setMaxWidth(Double.MAX_VALUE);
        box.getStyleClass().addAll("metric-card", "metric-" + tone);
        return box;
    }

    private static Label heading(String title) {
        Label label = new Label(title);
        label.getStyleClass().add("section-title");
        return label;
    }

    private static Label caption(String text) {
        Label label = new Label(text);
        label.getStyleClass().add("muted");
        return label;
    }

    private static VBox panel(String title, VBox content) {
        VBox panel = new VBox(8, heading(title), content);
        panel.getStyleClass().add("analytics-panel");
        panel.setMinWidth(0);
        return panel;
    }
    private static <T,R> TableColumn<T,R> column(String title,double width,java.util.function.Function<T,R> getter){TableColumn<T,R> c=new TableColumn<>(title);c.setPrefWidth(width);c.setCellValueFactory(v->new ReadOnlyObjectWrapper<>(getter.apply(v.getValue())));return c;}
    public record ChartFilter(String dimension,String value) { }
    private record RangeOption(String label, int hours) { }
}
