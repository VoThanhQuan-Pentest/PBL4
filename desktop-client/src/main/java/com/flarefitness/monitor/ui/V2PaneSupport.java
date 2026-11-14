package com.flarefitness.monitor.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.controller.DashboardController;

import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.scene.control.*;

import java.time.LocalDateTime;
import java.util.concurrent.CompletableFuture;
import java.util.function.*;

public final class V2PaneSupport {
    private V2PaneSupport() {}

    public static String text(JsonNode n, String key) {
        return n.path(key).isMissingNode() || n.path(key).isNull() ? "—" : n.path(key).asText();
    }

    public static String time(JsonNode n, String key) {
        try {
            return SocFormat.time(LocalDateTime.parse(n.path(key).asText()));
        } catch (Exception e) {
            return "—";
        }
    }

    public static Label label(String text) {
        var label = new Label(text);
        label.setWrapText(true);
        return label;
    }

    public static String reason(String header) {
        var dialog = new TextInputDialog();
        dialog.setHeaderText(header + " · lý do 10–2000 ký tự");
        String reason = dialog.showAndWait().orElse("").trim();
        return reason.length() >= 10 && reason.length() <= 2000 ? reason : null;
    }

    public static boolean confirm(String text) {
        return new Alert(Alert.AlertType.CONFIRMATION, text, ButtonType.CANCEL, ButtonType.OK)
                        .showAndWait()
                        .orElse(ButtonType.CANCEL)
                == ButtonType.OK;
    }

    public static TableColumn<JsonNode, String> column(
            String title, int width, Function<JsonNode, String> text) {
        var c = new TableColumn<JsonNode, String>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(v -> new ReadOnlyStringWrapper(text.apply(v.getValue())));
        c.setSortable(false);
        return c;
    }

    public static <T> void result(CompletableFuture<T> work, Label state, Consumer<T> success) {
        work.whenComplete(
                (value, failure) ->
                        Platform.runLater(
                                () -> {
                                    if (failure != null)
                                        state.setText(DashboardController.message(failure));
                                    else success.accept(value);
                                }));
    }
}
