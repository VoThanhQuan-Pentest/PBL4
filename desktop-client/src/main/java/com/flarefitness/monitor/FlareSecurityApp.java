package com.flarefitness.monitor;

import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.controller.DashboardController;
import com.flarefitness.monitor.controller.LoginController;
import com.flarefitness.monitor.model.SiemModels.User;
import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Rectangle2D;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Screen;
import javafx.stage.Stage;

public class FlareSecurityApp extends Application {
    private static Stage primaryStage;

    @Override
    public void start(Stage stage) throws IOException {
        primaryStage = stage;
        stage.setTitle("Flare Security Monitor");
        showLogin();
        stage.show();
    }

    public static void showLogin() throws IOException {
        FXMLLoader loader = new FXMLLoader(FlareSecurityApp.class.getResource("/fxml/login.fxml"));
        Parent root = loader.load();
        LoginController controller = loader.getController();
        controller.setOnAuthenticated(FlareSecurityApp::showDashboard);
        Rectangle2D bounds = currentScreen();
        boolean reopen = primaryStage.isShowing()
                && (primaryStage.isFullScreen() || primaryStage.isMaximized() || primaryStage.isIconified());
        // Recreate the native peer when leaving a special window mode so a late
        // geometry event from the previous dashboard cannot resize the login.
        if (reopen) primaryStage.hide();
        primaryStage.setOnCloseRequest(null);
        primaryStage.setFullScreen(false);
        primaryStage.setMaximized(false);
        primaryStage.setIconified(false);
        setScene(root, bounds, 640, 560, 480, 480);
        if (reopen) primaryStage.show();
    }

    public static void showDashboard(SiemApiClient apiClient, User user) {
        try {
            FXMLLoader loader = new FXMLLoader(FlareSecurityApp.class.getResource("/fxml/dashboard.fxml"));
            Parent root = loader.load();
            DashboardController controller = loader.getController();
            controller.initializeSession(apiClient, user);
            primaryStage.setOnCloseRequest(event -> controller.dispose());
            setScene(root, currentScreen(), 1440, 900, 1000, 680);
        } catch (IOException exception) {
            throw new IllegalStateException("Cannot open dashboard", exception);
        }
    }

    private static Rectangle2D currentScreen() {
        if (primaryStage.isShowing()) {
            double centerX = primaryStage.getX() + primaryStage.getWidth() / 2;
            double centerY = primaryStage.getY() + primaryStage.getHeight() / 2;
            var screens = Screen.getScreensForRectangle(centerX, centerY, 1, 1);
            if (!screens.isEmpty()) return screens.getFirst().getVisualBounds();
        }
        return Screen.getPrimary().getVisualBounds();
    }

    private static void setScene(Parent root, Rectangle2D bounds, double width, double height,
                                 double minWidth, double minHeight) {
        double fittedWidth = Math.min(width, bounds.getWidth());
        double fittedHeight = Math.min(height, bounds.getHeight());
        Scene scene = new Scene(root);
        scene.getStylesheets().add(FlareSecurityApp.class.getResource("/css/siem.css").toExternalForm());
        primaryStage.setMinWidth(Math.min(minWidth, fittedWidth));
        primaryStage.setMinHeight(Math.min(minHeight, fittedHeight));
        primaryStage.setResizable(true);
        primaryStage.setScene(scene);
        primaryStage.setWidth(fittedWidth);
        primaryStage.setHeight(fittedHeight);
        primaryStage.setX(bounds.getMinX() + (bounds.getWidth() - fittedWidth) / 2);
        primaryStage.setY(bounds.getMinY() + (bounds.getHeight() - fittedHeight) / 2);
    }

    public static void main(String[] args) {
        launch(args);
    }
}
