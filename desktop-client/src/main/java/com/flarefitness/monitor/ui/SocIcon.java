package com.flarefitness.monitor.ui;

import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;

/** Small, scalable glyphs sized independently of the labels beside them. */
public enum SocIcon {
    SHIELD("M12 2L21 6V12C21 17 17 20 12 23C7 20 3 17 3 12V6Z M12 4L5 7V12C5 16 8 19 12 20.7C16 19 19 16 19 12V7Z M8 11L10.5 13.5L16 8L17.5 9.5L10.5 16.5L6.5 12.5Z"),
    OVERVIEW("M2 2H11V11H2Z M4 4V9H9V4Z M13 2H22V11H13Z M15 4V9H20V4Z M2 13H11V22H2Z M4 15V20H9V15Z M13 13H22V22H13Z M15 15V20H20V15Z"),
    QUEUE("M3 4H7V7H3Z M9 4H22V6H9Z M3 10H7V13H3Z M9 10H22V12H9Z M3 16H7V19H3Z M9 16H22V18H9Z"),
    BLOCK("M12 2A10 10 0 1 0 12 22A10 10 0 1 0 12 2Z M12 4A8 8 0 0 1 18.32 16.91L7.09 5.68A8 8 0 0 1 12 4Z M16.91 18.32A8 8 0 0 1 5.68 7.09Z"),
    HISTORY("M12 2A10 10 0 1 0 12 22A10 10 0 1 0 12 2Z M12 4A8 8 0 1 1 12 20A8 8 0 1 1 12 4Z M11 6H13V11.6L17 14L16 15.7L11 12.7Z"),
    GEO("M12 2C16.4 2 20 5.6 20 10C20 16 12 23 12 23S4 16 4 10C4 5.6 7.6 2 12 2Z M12 4C8.7 4 6 6.7 6 10C6 13.8 10 18.5 12 20.2C14 18.5 18 13.8 18 10C18 6.7 15.3 4 12 4Z M12 7A3 3 0 1 0 12 13A3 3 0 1 0 12 7Z M12 9A1 1 0 1 1 12 11A1 1 0 1 1 12 9Z"),
    PULSE("M1 11H6L9 4L13 17L16 9H23V11H17.4L12.8 22L8.7 10L7.3 13H1Z"),
    ALERT("M12 2L23 21H1Z M12 6L4.5 19H19.5Z M11 10H13V14H11Z M11 15.5H13V17.5H11Z"),
    LAYERS("M12 2L23 8L12 14L1 8Z M12 4.2L5.1 8L12 11.8L18.9 8Z M2 12L12 17.5L22 12L23 13.8L12 20L1 13.8Z"),
    USER("M12 2A4.5 4.5 0 1 0 12 11A4.5 4.5 0 1 0 12 2Z M12 4A2.5 2.5 0 1 1 12 9A2.5 2.5 0 1 1 12 4Z M3 21V18C3 14.7 6 13 12 13S21 14.7 21 18V21H19V18C19 16 16.7 15 12 15S5 16 5 18V21Z"),
    REFRESH("M20 5V2H22V10H14V8H19C16 3 8 3 5 9L3 8C6 1 16 0 20 5Z M4 19V22H2V14H10V16H5C8 21 16 21 19 15L21 16C18 23 8 24 4 19Z"),
    EXIT("M3 3H13V5H5V19H13V21H3Z M16 6L22 12L16 18L14.6 16.6L18.2 13H9V11H18.2L14.6 7.4Z"),
    ARROW("M3 11H17L12 6L13.5 4.5L21 12L13.5 19.5L12 18L17 13H3Z"),
    SEARCH("M10 2A8 8 0 1 0 15 16.2L21 22L22.4 20.6L16.5 14.8A8 8 0 0 0 10 2Z M10 4A6 6 0 1 1 10 16A6 6 0 1 1 10 4Z"),
    COPY("M8 2H21V17H17V22H3V7H8Z M10 4V7H17V15H19V4Z M5 9V20H15V9Z"),
    EXPAND("M3 3H10V5H5V10H3Z M14 3H21V10H19V5H14Z M3 14H5V19H10V21H3Z M19 14H21V21H14V19H19Z");

    private final String shape;

    SocIcon(String shape) {
        this.shape = shape;
    }

    public Region glyph(double size) {
        Region glyph = new Region();
        glyph.getStyleClass().add("soc-icon");
        glyph.setStyle("-fx-shape: \"" + shape + "\";");
        glyph.setMinSize(size, size);
        glyph.setPrefSize(size, size);
        glyph.setMaxSize(size, size);
        glyph.setMouseTransparent(true);
        return glyph;
    }

    public StackPane tile(double size, double glyphSize, String style) {
        StackPane tile = new StackPane(glyph(glyphSize));
        tile.getStyleClass().addAll("icon-tile", style);
        tile.setMinSize(size, size);
        tile.setPrefSize(size, size);
        tile.setMaxSize(size, size);
        tile.setMouseTransparent(true);
        return tile;
    }
}
