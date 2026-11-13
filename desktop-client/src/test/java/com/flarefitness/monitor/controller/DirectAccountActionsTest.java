package com.flarefitness.monitor.controller;
import static org.junit.jupiter.api.Assertions.*;
import static com.flarefitness.monitor.controller.WorkspaceInteractionTest.fx;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.model.SiemModels;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import javafx.scene.*;
import javafx.scene.control.*;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import org.junit.jupiter.api.*;
class DirectAccountActionsTest {
    @BeforeAll static void toolkit(){WorkspaceInteractionTest.toolkit();}
    static void set(Object target,String field,Object value)throws Exception{var f=target.getClass().getDeclaredField(field);f.setAccessible(true);f.set(target,value);}
    @SuppressWarnings("unchecked") static Stage render(List<SiemModels.ResponseAccount> accounts,boolean partial)throws Exception {
        var at=LocalDateTime.now();var incident=new SiemModels.Incident("original","HTTP flood","flare-web","rate","203.0.113.20",at,"MEDIUM",50,"MEDIUM","INVESTIGATE","Observed request rate",false,"IN_PROGRESS","UNREVIEWED","soc",false,1,1,at,at,at,0,"ELASTIC",null,"SECURITY_DETECTION");
        var api=new SiemApiClient("http://127.0.0.1:1"){
            @Override public CompletableFuture<SiemModels.InvestigationSummary> investigationSummary(String id){return CompletableFuture.completedFuture(new SiemModels.InvestigationSummary(incident,Map.of(),Map.of(),"NO_DETECTION_LOG",at,at,List.of(),at,null,null,new SiemModels.ResponseTargets(accounts,partial?"PARTIAL":"AVAILABLE",partial)));}
            @Override public CompletableFuture<List<SiemModels.ContainmentAction>> containment(String id){return CompletableFuture.completedFuture(List.of());}
        };
        var c=new DashboardController();set(c,"api",api);set(c,"signedInUser",new SiemModels.User("soc","soc","SOC","SOC",null,null));set(c,"openIncidentId","original");
        Class<?> bundle=Class.forName(DashboardController.class.getName()+"$IncidentBundle");var constructor=bundle.getDeclaredConstructors()[0];constructor.setAccessible(true);
        Object data=constructor.newInstance(new SiemModels.IncidentDetail(incident,List.of()),List.of(),List.of(),List.of(),List.of(),0L,List.of());
        var method=DashboardController.class.getDeclaredMethod("incidentDetailNodes",bundle);method.setAccessible(true);
        var root=new VBox(((List<Node>)method.invoke(c,data)).toArray(Node[]::new));var stage=new Stage();stage.setScene(new Scene(root,1200,900));stage.show();return stage;
    }
    @Test void singleAccountEnablesBothButtonsWithoutSelectingALog()throws Exception {
        Stage stage=fx(()->render(List.of(new SiemModels.ResponseAccount("a","demo01","event-a")),false));
        try{fx(()->{var root=stage.getScene().getRoot();root.applyCss();root.layout();assertFalse(((Button)root.lookup("#revoke-customer-sessions")).isDisable());assertFalse(((Button)root.lookup("#isolate-customer-account")).isDisable());assertFalse(root.lookup("#response-account-choice").isVisible());assertTrue(root.lookupAll(".button").stream().map(n->((Button)n).getText()).noneMatch(text->text.contains("Chọn tài khoản cho ca này")));return null;});}finally{fx(()->{stage.close();return null;});}
    }
    @Test void multipleAccountsAreSelectedInlineBeforeActionsBecomeAvailable()throws Exception {
        Stage stage=fx(()->render(List.of(new SiemModels.ResponseAccount("a","demo01","a"),new SiemModels.ResponseAccount("b","demo02","b")),false));
        try{fx(()->{var root=stage.getScene().getRoot();root.applyCss();root.layout();var action=(Button)root.lookup("#isolate-customer-account");assertTrue(action.isDisable());var choice=(ComboBox<?>)root.lookup("#response-account-choice");assertTrue(choice.isVisible());choice.getSelectionModel().select(1);assertFalse(action.isDisable());return null;});}finally{fx(()->{stage.close();return null;});}
    }
    @Test void anIncompleteSingleCandidateIsNotAutomaticallySelected()throws Exception {
        Stage stage=fx(()->render(List.of(new SiemModels.ResponseAccount("a","demo01","a")),true));
        try{fx(()->{var root=stage.getScene().getRoot();root.applyCss();root.layout();assertTrue(((Button)root.lookup("#revoke-customer-sessions")).isDisable());return null;});}finally{fx(()->{stage.close();return null;});}
    }
}
