package com.flarefitness.monitor.ui;

import com.flarefitness.monitor.api.SiemApiClient;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.concurrent.CompletableFuture;
import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;

/** Human-readable local catalog. No rule editing or model activation. */
public final class RulesAndAiPane extends VBox {
    private final SiemApiClient api;
    private final VBox rules=new VBox(10),stats=new VBox(8);
    private final Label error=new Label();
    private boolean disposed;
    private long generation;
    private CompletableFuture<?> request;
    private final HistoryRangePicker range;
    public RulesAndAiPane(SiemApiClient api){
        this.api=api;setSpacing(12);range=new HistoryRangePicker(r->refresh());
        var refresh=new Button("Làm mới");refresh.setOnAction(e->refresh());error.getStyleClass().add("error-text");error.setWrapText(true);
        var tabs=new TabPane(new Tab("Rules · Nginx / Gateway / ELK",scroll(rules)),new Tab("AI phân tích",scroll(stats)));tabs.getTabs().forEach(t->t.setClosable(false));VBox.setVgrow(tabs,Priority.ALWAYS);
        getChildren().addAll(new HBox(8,range,refresh),error,tabs);refresh();
    }
    private ScrollPane scroll(VBox pane){var scroll=new ScrollPane(pane);scroll.setFitToWidth(true);return scroll;}
    private void refresh(){
        long current=++generation;if(request!=null)request.cancel(true);error.setText("");var selected=range.range();
        request=api.rulesCatalog().thenCombine(api.aiSummary(selected.from(),selected.to()),(a,b)->new JsonNode[]{a,b}).whenComplete((data,failure)->Platform.runLater(()->{
            if(disposed||generation!=current)return;
            if(failure!=null){error.setText("Chưa tải được catalog/thống kê · "+message(failure));return;}
            rules.getChildren().clear();stats.getChildren().clear();
            rules.getChildren().add(label(data[0].path("configuration_note").asText()));
            var policy=data[0].path("gateway_policy");rules.getChildren().add(label("Gateway: published "+policy.path("published_version").asText()+" · applied ACK "+policy.path("applied_version").asText("chưa có")+" · "+policy.path("gateway_state").asText()));
            stats.getChildren().add(label("Kết quả từ log còn lưu; đếm từng lượt đánh giá theo model/mode, không phải số hacker. AI hiện không có cơ chế tự chặn IP."));
            for(var model:data[0].path("model_policy"))stats.getChildren().add(label("Model "+model.path("model_version").asText()+" · mode "+model.path("mode").asText()));
            for(var item:data[0].path("entries")){
                var card=new VBox(5,label(item.path("name").asText()+" · "+item.path("category").asText()),label(item.path("description").asText()),label(item.path("effect").asText()));card.getStyleClass().add("note-card");
                var provenance=new Label("Nguồn cấu hình: "+item.path("source").asText()+" · SHA256 "+item.path("source_sha256").asText());provenance.setWrapText(true);provenance.getStyleClass().add("muted");card.getChildren().add(provenance);
                if("AI_POLICY".equals(item.path("category").asText()))stats.getChildren().add(card);else rules.getChildren().add(card);
            }
            if(data[1].path("by_model").isEmpty())stats.getChildren().add(label("Không có lượt post-login baseline được lưu trong khoảng chọn; không suy ra hệ thống chưa từng có tấn công."));
            for(var row:data[1].path("by_shadow_model"))stats.getChildren().add(label("Candidate / SHADOW · không thực thi · manifest "+row.path("model_manifest_sha256").asText()+" · "+row.path("status").asText()+" · "+row.path("recommendation").asText()+" · lượt "+row.path("evaluations").asText()));
            for(var row:data[1].path("by_model"))stats.getChildren().add(label(row.path("model_version").asText()+" · "+row.path("mode").asText()+" · "+row.path("decision").asText()+" · "+row.path("outcome").asText()+" · lượt "+row.path("evaluations").asText()+" · có điểm model "+row.path("scored").asText()));
        }));
    }
    public void refreshView(){refresh();}
    public void dispose(){disposed=true;generation++;if(request!=null)request.cancel(true);}
    private static Label label(String text){var label=new Label(text);label.setWrapText(true);return label;}
    private static String message(Throwable e){while(e.getCause()!=null)e=e.getCause();return e.getMessage()==null?"Lỗi dữ liệu":e.getMessage();}
}
