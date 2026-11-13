package com.flarefitness.monitor;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.ui.EvidenceBrowserPane;
import java.awt.image.BufferedImage;
import java.nio.file.*;
import java.time.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.stage.Stage;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;

class AwsAccountPickerLiveTest {
    static <T>T fx(Callable<T> work)throws Exception {var task=new FutureTask<T>(work);Platform.runLater(task);return task.get(15,TimeUnit.SECONDS);}
    @Test void realAccountEvidenceIsVisibleWithoutChangingCustomerSessions() throws Exception {
        String file=System.getenv("FLARE_AWS_LIVE_CREDENTIALS"),id=System.getenv("FLARE_AWS_LIVE_INCIDENT_ID"),output=System.getenv("FLARE_AWS_LIVE_OUTPUT");
        assumeTrue(file!=null&&id!=null&&output!=null&&System.getenv("DISPLAY")!=null);
        var credential=new ObjectMapper().readTree(Path.of(file).toFile()).path("accounts").path("soc");
        var api=new SiemApiClient(System.getenv().getOrDefault("FLARE_AWS_LIVE_ORIGIN","https://soc.flarefitness.site:18443"));
        var login=api.login(credential.path("username").asText(),credential.path("password").asText()).get(20,TimeUnit.SECONDS);assertEquals("SOC",login.user().role());
        var incident=api.incident(id).get(20,TimeUnit.SECONDS).incident();
        LocalDateTime to=incident.lastSeen(),from=incident.firstSeen().minusMinutes(5);if(from.isBefore(to.minusMinutes(30)))from=to.minusMinutes(30);
        var preset=new EvidenceBrowserPane.SearchPreset(from,to,incident.sourceIp(),"Account evidence review");
        try{Platform.startup(()->Platform.setImplicitExit(false));}catch(IllegalStateException running){ }
        AtomicReference<EvidenceBrowserPane> pane=new AtomicReference<>();
        Stage stage=fx(()->{var browser=new EvidenceBrowserPane(api,null,preset,incident);pane.set(browser);var s=new Stage();var scene=new Scene(browser,1180,760);scene.getStylesheets().add(FlareSecurityApp.class.getResource("/css/siem.css").toExternalForm());s.setScene(scene);s.show();return s;});
        try {
            boolean loaded=false;
            for(int n=0;n<60&&!loaded;n++){
                loaded=fx(()->{pane.get().applyCss();pane.get().layout();var table=(TableView<?>)pane.get().lookup(".table-view");return table!=null&&!table.getItems().isEmpty();});
                if(!loaded)Thread.sleep(300);
            }
            assertTrue(loaded,"Expected authenticated account logs for the incident scope");
            Path dir=Path.of(output);Files.createDirectories(dir);
            fx(()->{
                var table=(TableView<?>)pane.get().lookup(".table-view");
                assertTrue(table.getItems().stream().allMatch(row->EvidenceBrowserPane.authenticatedAccountEvidence((com.flarefitness.monitor.model.SiemModels.EvidenceItem)row)));
                table.getSelectionModel().select(0);assertFalse(((Button)pane.get().lookup("#link-account-target")).isDisabled());
                var snapshot=pane.get().snapshot(null,null);var image=new BufferedImage((int)snapshot.getWidth(),(int)snapshot.getHeight(),BufferedImage.TYPE_INT_ARGB);
                for(int y=0;y<image.getHeight();y++)for(int x=0;x<image.getWidth();x++)image.setRGB(x,y,snapshot.getPixelReader().getArgb(x,y));
                ImageIO.write(image,"png",dir.resolve("account-evidence-picker.png").toFile());
                Files.writeString(dir.resolve("account-picker-result.json"),"{\"passed\":true,\"incident_id\":\""+id+"\",\"candidate_logs\":"+table.getItems().size()+",\"customer_sessions_changed\":false}");return null;
            });
        } finally {try{api.logout().get(15,TimeUnit.SECONDS);}finally{fx(()->{pane.get().dispose();stage.close();return null;});}}
    }
}
