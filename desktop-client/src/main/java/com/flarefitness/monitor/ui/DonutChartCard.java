package com.flarefitness.monitor.ui;

import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Cursor;
import javafx.scene.chart.PieChart;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;

final class DonutChartCard extends VBox {
    private static final double RING_SIZE = 150;
    private static final double COMPACT_WIDTH = 376;
    private final PieChart chart = new PieChart();
    private final Label totalLabel = new Label("0");
    private final VBox legend = new VBox(3);
    private final Function<String, String> labelFor;
    private final Map<String, String> colors;
    private final Consumer<String> onSelected;
    private Map<String, Long> displayed;

    DonutChartCard(String title, String chartId, Function<String, String> labelFor,
                   Map<String, String> colors, Consumer<String> onSelected) {
        super(10);
        this.labelFor = labelFor;
        this.colors = colors;
        this.onSelected = onSelected;
        getStyleClass().add("donut-card");
        setMinWidth(0);
        setMaxWidth(Double.MAX_VALUE);

        Label titleLabel = new Label(title);
        titleLabel.getStyleClass().add("section-title");
        chart.setId(chartId);
        chart.setAccessibleText(title);
        chart.setLegendVisible(false);
        chart.setLabelsVisible(false);
        chart.setAnimated(false);
        chart.setClockwise(true);
        chart.setStartAngle(90);
        chart.setPrefSize(RING_SIZE, RING_SIZE);

        Circle hole = new Circle(51);
        hole.getStyleClass().add("donut-hole");
        Label totalCaption = new Label("ca trong khoảng");
        totalCaption.getStyleClass().add("donut-total-caption");
        totalLabel.getStyleClass().add("donut-total");
        VBox center = new VBox(1, totalLabel, totalCaption);
        center.setAlignment(Pos.CENTER);
        center.setMouseTransparent(true);
        StackPane chartStack = new StackPane(chart, hole, center);
        chartStack.setMinSize(RING_SIZE, RING_SIZE);
        chartStack.setMaxSize(RING_SIZE, RING_SIZE);
        legend.setMinWidth(0);
        legend.setAlignment(Pos.CENTER_LEFT);

        BorderPane body = new BorderPane(legend);
        body.setLeft(chartStack);
        BorderPane.setAlignment(chartStack, Pos.CENTER);
        BorderPane.setMargin(legend, new Insets(0, 0, 0, 12));
        widthProperty().addListener((observable, before, width) -> {
            boolean stacked = width.doubleValue() < COMPACT_WIDTH;
            if (stacked == (body.getTop() != null)) return;
            if (stacked) {
                body.setLeft(null);
                body.setTop(chartStack);
            } else {
                body.setTop(null);
                body.setLeft(chartStack);
            }
            BorderPane.setMargin(legend, stacked ? new Insets(6, 0, 0, 0) : new Insets(0, 0, 0, 12));
        });
        getChildren().addAll(titleLabel, body);
        update(Map.of());
    }

    void update(Map<String, Long> values) {
        Map<String, Long> counts = values == null ? Map.of() : values.entrySet().stream()
                .filter(entry -> entry.getKey() != null && entry.getValue() != null && entry.getValue() > 0)
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
        if (counts.equals(displayed)) return;
        displayed = counts;
        long total = counts.values().stream().mapToLong(Long::longValue).sum();
        totalLabel.setText(SocFormat.count(total));
        Object focusedKey = getScene() != null && getScene().getFocusOwner() instanceof Button button
                && button.getParent() == legend ? button.getUserData() : null;
        legend.getChildren().clear();
        if (counts.isEmpty()) {
            chart.getData().clear();
            PieChart.Data empty = new PieChart.Data("Chưa có dữ liệu", 1);
            styleSlice(empty, "#34465e", null, null);
            chart.getData().add(empty);
            Label noData = new Label("Chưa có ca trong khoảng này.");
            noData.getStyleClass().add("muted");
            noData.setWrapText(true);
            legend.getChildren().add(noData);
            return;
        }

        var chartData = FXCollections.<PieChart.Data>observableArrayList();
        var entries = counts.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed()
                .thenComparing(Map.Entry.comparingByKey())).toList();
        for (var entry : entries) {
            String key = entry.getKey();
            String label = labelFor.apply(key);
            long value = entry.getValue();
            String color = colors.getOrDefault(key, "#98acc4");
            String share = String.format(Locale.forLanguageTag("vi-VN"), "%.1f%%", 100.0 * value / total);
            String tooltip = label + " · " + SocFormat.count(value) + " ca (" + share + ")";
            var data = new PieChart.Data(label, value);
            Button button = legendButton(key, label, value, share, color, tooltip);
            styleSlice(data, color, button, tooltip);
            chartData.add(data);
            legend.getChildren().add(button);
            if (key.equals(focusedKey)) button.requestFocus();
        }
        chart.setData(chartData);
    }

    private Button legendButton(String key, String label, long value, String percentage, String color, String tooltip) {
        Circle swatch = new Circle(4.5, Color.web(color));
        Label name = new Label(label);
        name.getStyleClass().add("donut-legend-name");
        name.setMinWidth(0);
        Label count = new Label(SocFormat.count(value));
        count.getStyleClass().add("donut-legend-count");
        Label ratio = new Label(percentage);
        ratio.getStyleClass().add("donut-legend-value");
        Region gap = new Region();
        HBox.setHgrow(gap, Priority.ALWAYS);
        HBox row = new HBox(7, swatch, name, gap, count, ratio);
        row.setAlignment(Pos.CENTER_LEFT);
        Button button = new Button();
        button.setGraphic(row);
        button.setMaxWidth(Double.MAX_VALUE);
        button.setMinWidth(0);
        button.getStyleClass().add("donut-legend-button");
        button.setAccessibleText(tooltip);
        button.setTooltip(new Tooltip(tooltip));
        button.setUserData(key);
        button.setOnAction(event -> onSelected.accept(key));
        return button;
    }

    private void styleSlice(PieChart.Data data, String color, Button selector, String tooltipText) {
        data.nodeProperty().addListener((ignored, oldNode, node) -> {
            if (node == null) return;
            node.setStyle("-fx-pie-color: " + color + ";");
            if (selector != null) {
                Tooltip.install(node, new Tooltip(tooltipText));
                node.setAccessibleText(tooltipText);
                node.setCursor(Cursor.HAND);
                node.setOnMouseClicked(event -> selector.fire());
                node.opacityProperty().bind(javafx.beans.binding.Bindings.when(selector.hoverProperty()
                        .or(selector.focusedProperty()).or(node.hoverProperty())).then(.82).otherwise(1.0));
            }
        });
    }
}
