package com.flarefitness.monitor.controller;

import static org.junit.jupiter.api.Assertions.*;
import static com.flarefitness.monitor.controller.WorkspaceInteractionTest.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.model.SiemModels;
import com.flarefitness.monitor.ui.EvidenceBrowserPane;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.stage.Stage;
import org.junit.jupiter.api.*;

class AccountEvidencePickerTest {
    @BeforeAll static void toolkit(){WorkspaceInteractionTest.toolkit();}
    static SiemModels.EvidenceItem event(String dataset,String user,String name) throws Exception {
        var mapper=new ObjectMapper();var hit=mapper.createObjectNode();hit.put("_index","logs-"+dataset+"-lab");hit.put("_id",dataset+user);
        var source=hit.putObject("_source");source.putObject("event").put("dataset",dataset);if(user!=null)source.putObject("user").put("id",user).put("name",name);
        return new SiemModels.EvidenceItem(hit,null);
    }
    @Test void onlyAuthenticatedSecurityEventsCanBeSelectedForAccountHandling() throws Exception {
        assertTrue(EvidenceBrowserPane.authenticatedAccountEvidence(event("flare.security","customer-one","demo01")));
        assertFalse(EvidenceBrowserPane.authenticatedAccountEvidence(event("nginx.access","customer-one","demo01")));
        assertFalse(EvidenceBrowserPane.authenticatedAccountEvidence(event("flare.security",null,null)));
    }
    @Test void pickerStartsAtIncidentScopeAndRejectsMixedAccountSelections() throws Exception {
        var at=LocalDateTime.of(2026,11,13,8,39);var records=List.of(event("flare.security","one","demo01"),event("nginx.access",null,null),event("flare.security","two","demo02"));
        List<Object> requested=new ArrayList<>();
        var api=new SiemApiClient("http://127.0.0.1:8089"){
            @Override public CompletableFuture<SiemModels.EvidencePage> evidence(LocalDateTime from,LocalDateTime to,String dataset,String trace,String ip,String account,String cursor){
                requested.addAll(List.of(from,to,dataset,ip));return CompletableFuture.completedFuture(new SiemModels.EvidencePage(records,null,"AVAILABLE"));
            }
        };
        var preset=new EvidenceBrowserPane.SearchPreset(at.minusMinutes(5),at,"42.1.88.211","Account review");
        var stage=fx(()->{var s=new Stage();s.setScene(new Scene(new EvidenceBrowserPane(api,null,preset),1000,700));s.show();return s;});
        try {
            fx(()->null);
            fx(()->{
                var root=stage.getScene().getRoot();root.applyCss();root.layout();
                var table=(TableView<?>)root.lookup(".table-view");assertEquals(2,table.getItems().size());
                table.getSelectionModel().selectAll();
                javafx.application.Platform.runLater(()->chooseDialog("Cancel"));
                ((Button)root.lookup("#create-account-incident")).fire();
                assertTrue(root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast).anyMatch(l->l.getText().contains("một tài khoản")));
                assertEquals(List.of(at.minusMinutes(5),at,"flare.security","42.1.88.211"),requested);return null;
            });
        } finally {fx(()->{stage.close();return null;});}
    }
    @Test void originalCaseSelectionUsesLinkEndpointInsteadOfCreatingAnotherCase() throws Exception {
        var at=LocalDateTime.of(2026,11,13,8,39);var record=event("flare.security","one","demo01");
        var parent=WorkspaceInteractionTest.incident("original-case");List<String> linked=new ArrayList<>();
        var api=new SiemApiClient("http://127.0.0.1:8089"){
            @Override public CompletableFuture<SiemModels.EvidencePage> evidence(LocalDateTime from,LocalDateTime to,String dataset,String trace,String ip,String account,String cursor){return CompletableFuture.completedFuture(new SiemModels.EvidencePage(List.of(record),null,"AVAILABLE"));}
            @Override public CompletableFuture<SiemModels.Incident> linkAccountTarget(SiemModels.Incident incident,SiemModels.EvidenceItem selected){linked.add(incident.id());assertSame(record,selected);return CompletableFuture.completedFuture(incident);}
            @Override public CompletableFuture<SiemModels.Incident> createIncident(String title,List<SiemModels.EvidenceItem> selected){fail("Must not create another incident");return null;}
        };
        var stage=fx(()->{var s=new Stage();s.setScene(new Scene(new EvidenceBrowserPane(api,null,new EvidenceBrowserPane.SearchPreset(at.minusMinutes(5),at,"42.1.88.211","unused"),parent),1000,700));s.show();return s;});
        try {fx(()->null);fx(()->{var root=stage.getScene().getRoot();root.applyCss();root.layout();var table=(TableView<?>)root.lookup(".table-view");assertEquals(SelectionMode.SINGLE,table.getSelectionModel().getSelectionMode());table.getSelectionModel().select(0);((Button)root.lookup("#link-account-target")).fire();return null;});fx(()->null);assertEquals(List.of("original-case"),linked);}
        finally {fx(()->{stage.close();return null;});}
    }

}
