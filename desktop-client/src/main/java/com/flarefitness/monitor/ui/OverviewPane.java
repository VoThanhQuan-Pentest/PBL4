package com.flarefitness.monitor.ui;

import com.flarefitness.monitor.model.SiemModels;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

/** Operational metrics and distributions for the selected interval. */
public class OverviewPane extends VBox {
    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("dd/MM HH:mm")
            .withZone(ZoneId.of("Asia/Ho_Chi_Minh"));
    private static final Map<String, String> SEVERITY_COLORS = Map.of(
            "URGENT", "#f4829d", "HIGH", "#ffc190", "MEDIUM", "#b8a5f5", "LOW", "#79d9c7");
    private static final Map<String, String> ORIGIN_COLORS = Map.of(
            "ELASTIC", "#84c8ff", "PREVENTION", "#75d9c7", "CORRELATION", "#beabff", "MANUAL", "#f2c487");

    private final ComboBox<RangeOption> range=new ComboBox<>();
    private final Label staleLabel=new Label();
    private final Label open=value(),high=value(),unassigned=value(),pending=value();
    private final DonutChartCard severity, origin;
    private final CategoryAxis timeAxis = new CategoryAxis();
    private final NumberAxis countAxis = new NumberAxis(0, 5, 1);
    private final BarChart<String, Number> trend = new BarChart<>(timeAxis, countAxis);
    private final Label noTrend = new Label("Chưa có dữ liệu theo giờ");
    private final BorderPane timeLabels = new BorderPane();
    private List<SiemModels.InvestigationTrend> displayedTrend = List.of();

    public OverviewPane(Consumer<ChartFilter> onFilter, Runnable onRangeChanged){
        super(12);
        getStyleClass().add("overview-pane");
        range.getItems().addAll(new RangeOption("1 giờ",1),new RangeOption("24 giờ",24),new RangeOption("7 ngày",168));range.getSelectionModel().select(1);range.setOnAction(e->onRangeChanged.run());
        staleLabel.getStyleClass().add("stale-banner");staleLabel.setManaged(false);staleLabel.setVisible(false);
        HBox metrics=new HBox(12,card("CA ĐANG MỞ",open),card("HIGH / URGENT ĐANG MỞ",high),card("CA MỞ CHƯA CÓ NGƯỜI XỬ LÝ",unassigned),card("RESPONSE CHỜ / LỖI",pending));metrics.getChildren().forEach(n->HBox.setHgrow(n,Priority.ALWAYS));
        severity = new DonutChartCard("Mức độ", "overview-severity-pie", SocFormat::label,
                SEVERITY_COLORS, key -> onFilter.accept(new ChartFilter("severity", key)));
        origin = new DonutChartCard("Nguồn phát hiện", "overview-origin-pie", IncidentPresentation::sourceName,
                ORIGIN_COLORS, key -> onFilter.accept(new ChartFilter("origin", key)));
        GridPane distributions = new GridPane();
        distributions.setHgap(12);
        for (int index = 0; index < 2; index++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(50);
            distributions.getColumnConstraints().add(column);
        }
        distributions.addRow(0, severity, origin);
        getChildren().addAll(new HBox(10,new Label("Khoảng thời gian"),range), staleLabel,
                metrics, distributions, trendPanel());
    }

    private VBox trendPanel() {
        trend.setAnimated(false);
        trend.setLegendVisible(false);
        trend.setVerticalGridLinesVisible(false);
        trend.setHorizontalZeroLineVisible(false);
        trend.setBarGap(0);
        trend.setMinWidth(0);
        trend.setPrefHeight(214);
        trend.setAccessibleText("Số ca ghi nhận theo từng giờ, giờ Việt Nam");
        timeAxis.setTickMarkVisible(false);
        countAxis.setMinorTickVisible(false);
        noTrend.getStyleClass().add("trend-empty");
        noTrend.setMouseTransparent(true);
        trend.setOpacity(.36);
        timeLabels.getStyleClass().add("trend-time-labels");
        timeLabels.setVisible(false);
        timeLabels.setManaged(false);
        Label title = new Label("Ca ghi nhận theo giờ");
        title.getStyleClass().add("section-title");
        Label zone = new Label("Giờ Việt Nam · UTC+7");
        zone.getStyleClass().add("muted");
        HBox header = new HBox(10, title);
        var space = new javafx.scene.layout.Region();
        HBox.setHgrow(space, Priority.ALWAYS);
        header.getChildren().addAll(space, zone);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox panel = new VBox(6, header, new StackPane(trend, noTrend), timeLabels);
        panel.getStyleClass().add("trend-card");
        return panel;
    }

    public int selectedHours(){return range.getValue()==null?24:range.getValue().hours();}
    public void setLoading(boolean loading){range.setDisable(loading);}
    public void update(SiemModels.DashboardSummary summary) {
        open.setText(SocFormat.count(summary.byStatus().entrySet().stream()
                .filter(e -> !"CLOSED".equals(e.getKey())).mapToLong(Map.Entry::getValue).sum()));
        severity.update(summary.bySeverity());
        origin.update(summary.byOrigin());
        staleLabel.setVisible(false);
        staleLabel.setManaged(false);
    }
    public void updateMetrics(SiemModels.InvestigationMetrics metrics) {
        open.setText(SocFormat.count(metrics.open()));high.setText(SocFormat.count(metrics.highOpen()));unassigned.setText(SocFormat.count(metrics.unassignedOpen()));pending.setText(SocFormat.count(metrics.responsePendingFailed()));
        List<SiemModels.InvestigationTrend> points = metrics.trend() == null ? List.of() : metrics.trend();
        if (displayedTrend.equals(points)) return;
        displayedTrend = List.copyOf(points);
        noTrend.setVisible(points.isEmpty());
        trend.setOpacity(points.isEmpty() ? .36 : 1);
        long peak = points.stream().mapToLong(SiemModels.InvestigationTrend::count).max().orElse(0);
        double tick = Math.max(1, Math.ceil(peak / 5.0));
        countAxis.setUpperBound(tick * 5);
        countAxis.setTickUnit(tick);
        trend.setCategoryGap(points.size() > 48 ? 1 : 5);
        XYChart.Series<String, Number> series = new XYChart.Series<>();
        for (var point : points) {
            String time = HOUR.format(LocalDateTime.parse(point.hour()).toInstant(ZoneOffset.UTC));
            var bar = new XYChart.Data<String, Number>(time, point.count());
            String value = time + " · " + SocFormat.count(point.count()) + " ca";
            bar.nodeProperty().addListener((observable, previous, node) -> {
                if (node == null) return;
                Tooltip.install(node, new Tooltip(value));
                node.setAccessibleHelp(value);
            });
            series.getData().add(bar);
        }
        boolean compactLabels = points.size() > 5;
        timeAxis.setTickLabelsVisible(!compactLabels);
        timeLabels.setVisible(compactLabels);
        timeLabels.setManaged(compactLabels);
        if (compactLabels) {
            var bars = series.getData();
            timeLabels.setLeft(new Label(bars.getFirst().getXValue()));
            timeLabels.setCenter(new Label(bars.get(bars.size() / 2).getXValue()));
            timeLabels.setRight(new Label(bars.getLast().getXValue()));
        }
        trend.getData().setAll(List.of(series));
    }

    public void showRefreshError(String message){staleLabel.setText("Dữ liệu lần tải thành công trước · "+message);staleLabel.setVisible(true);staleLabel.setManaged(true);}
    private static Label value(){Label label=new Label("—");label.getStyleClass().add("metric-value");return label;}
    private static VBox card(String title,Label value){Label caption=new Label(title);caption.getStyleClass().add("metric-label");VBox box=new VBox(8,caption,value);box.setMaxWidth(Double.MAX_VALUE);box.getStyleClass().add("metric-card");return box;}
    public record ChartFilter(String dimension,String value) { }
    private record RangeOption(String label,int hours){@Override public String toString(){return label;}}
}
