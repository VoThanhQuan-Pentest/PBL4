package com.flarefitness.monitor.controller;

import static org.junit.jupiter.api.Assertions.*;
import com.flarefitness.monitor.FlareSecurityApp;
import com.flarefitness.monitor.model.SiemModels;
import com.flarefitness.monitor.ui.HistoryRangePicker;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.*;
import javafx.scene.control.*;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.junit.jupiter.api.*;

class SocWorkspaceUiTest {
    @BeforeAll static void toolkit(){WorkspaceInteractionTest.toolkit();}
    @Test void bothSocRolesStartAtDashboardAndQueueHasNoTierFilter() throws Exception {
        for(String role:List.of("SOC L1","SOC L2")){
            WorkspaceInteractionTest.fx(()->{
                var loader=new FXMLLoader(FlareSecurityApp.class.getResource("/fxml/dashboard.fxml"));Parent root=loader.load();DashboardController controller=loader.getController();Stage stage=new Stage();
                stage.setScene(new Scene(root,1366,768));stage.getScene().getStylesheets().add(FlareSecurityApp.class.getResource("/css/siem.css").toExternalForm());stage.show();
                try{
                    controller.initializeSession(new WorkspaceInteractionTest.Api(),new SiemModels.User("analyst","analyst",role,"Analyst",null,null));
                    assertEquals("overview",WorkspaceInteractionTest.field(controller,"currentView"));
                    var open=DashboardController.class.getDeclaredMethod("showAlerts");open.setAccessible(true);open.invoke(controller);
                    assertTrue(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast).noneMatch(l->l.getText().equals("Tier")));
                    List<String> options=new ArrayList<>();root.lookupAll(".combo-box").forEach(n->((ComboBox<?>)n).getItems().forEach(item->options.add(item.toString())));
                    assertFalse(options.stream().anyMatch(s->s.contains("My tier")||s.contains("Both tiers")));
                    assertTrue(options.stream().anyMatch(s->s.contains("ELK + AI")));assertTrue(root.lookupAll(".button").stream().filter(Button.class::isInstance).map(Button.class::cast).anyMatch(b->b.getText().contains("Khoảng thời gian")));
                    var table=(TableView<?>)WorkspaceInteractionTest.field(controller,"incidentTable");assertEquals(10,table.getColumns().size());
                    assertEquals("Endpoint",table.getColumns().get(4).getText());assertEquals("Tài khoản",table.getColumns().get(6).getText());
                    assertEquals("IP nguồn",table.getColumns().get(3).getText());assertEquals("Nguồn phát hiện",table.getColumns().get(2).getText());
                    for(int[] size:new int[][]{{1366,768},{1920,1080}}){stage.setWidth(size[0]);stage.setHeight(size[1]);root.applyCss();root.layout();WorkspaceInteractionTest.snapshot(root,"soc-workspace-"+role.replace(" ","")+"-"+size[0]);}
                }finally{controller.dispose();stage.close();}return null;
            });
        }
    }
    @Test void calendarRejectsFutureTypedDatesAndAcceptsYearsOfHistory() throws Exception {
        WorkspaceInteractionTest.fx(()->{
            AtomicReference<HistoryRangePicker.Range> applied=new AtomicReference<>();AtomicReference<Throwable> failure=new AtomicReference<>();
            var picker=new HistoryRangePicker(applied::set);Stage stage=new Stage();stage.setScene(new Scene(picker,900,100));stage.show();
            Platform.runLater(()->{
                DialogPane pane=null;
                try{
                    pane=Window.getWindows().stream().filter(w->w.isShowing()&&w.getScene()!=null&&w.getScene().getRoot() instanceof DialogPane).map(w->(DialogPane)w.getScene().getRoot()).findFirst().orElseThrow();
                    List<DatePicker> dates=new ArrayList<>();pane.lookupAll(".date-picker").forEach(n->dates.add((DatePicker)n));assertEquals(2,dates.size());
                    // Determine order by the row position in the grid.
                    dates.sort(Comparator.comparingInt(d->javafx.scene.layout.GridPane.getRowIndex(d)));
                    dates.get(0).getEditor().setText("01/01/2020");dates.get(1).getEditor().setText("01/01/2999");
                    ((Button)pane.lookupButton(ButtonType.APPLY)).fire();assertNull(applied.get());assertTrue(pane.getScene().getWindow().isShowing());
                    dates.get(1).getEditor().setText("01/01/2021");((Button)pane.lookupButton(ButtonType.APPLY)).fire();
                }catch(Throwable e){failure.set(e);if(pane!=null)((Button)pane.lookupButton(ButtonType.CANCEL)).fire();}
            });
            try{((Button)picker.getChildren().getFirst()).fire();if(failure.get()!=null)throw new AssertionError(failure.get());assertNotNull(applied.get());assertEquals(2020,applied.get().from().atOffset(ZoneOffset.UTC).atZoneSameInstant(ZoneId.of("Asia/Ho_Chi_Minh")).getYear());assertTrue(Duration.between(applied.get().from(),applied.get().to()).toDays()>360);}finally{stage.close();}return null;
        });
    }
}
