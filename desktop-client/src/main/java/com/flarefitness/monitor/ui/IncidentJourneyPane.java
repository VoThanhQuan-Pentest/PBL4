package com.flarefitness.monitor.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.monitor.api.SiemApiClient;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;

/** Retained server observations, explicitly distinguished from model decisions. */
public final class IncidentJourneyPane extends VBox {
    private final Label status=new Label("Đang tải hành trình…");
    private final VBox entries=new VBox(8);
    private final SiemApiClient api;
    private final String incident;
    private boolean disposed;
    private int page;
    private final Map<Integer,String> cursors=new HashMap<>();
    private final Button previous=new Button("← Trước"),next=new Button("Tiếp →");
    private long generation;
    private CompletableFuture<?> request;
    public IncidentJourneyPane(SiemApiClient api,String incident){
        this.api=api;this.incident=incident;setSpacing(10);status.setWrapText(true);
        var refresh=new Button("Làm mới hành trình");refresh.setOnAction(e->{page=0;cursors.clear();refresh();});
        previous.setOnAction(e->{if(page>0){page--;refresh();}});next.setOnAction(e->{page++;refresh();});
        getChildren().addAll(status,new HBox(8,refresh,previous,next),entries);refresh();
    }
    private void refresh(){
        long current=++generation;if(request!=null)request.cancel(true);
        request=api.journey(incident,cursors.get(page)).whenComplete((data,failure)->Platform.runLater(()->{
            if(disposed||generation!=current)return;
            if(failure!=null){status.setText("Chưa tải được hành trình · "+message(failure));return;}
            entries.getChildren().clear();previous.setDisable(page==0);next.setDisable(!data.path("partial").asBoolean());
            if(data.path("next_cursor").isTextual())cursors.put(page+1,data.path("next_cursor").asText());
            status.setText("Tài khoản: "+data.path("account_name").asText("Chưa ghi nhận")+" ["+data.path("account_id").asText("chưa có ID")+"]\n"+data.path("note").asText()+ (data.path("partial").asBoolean()?"\nCòn sự kiện tiếp theo; dùng nút Tiếp hoặc xem log gốc.":""));
            List<JsonNode> loaded=new ArrayList<>();data.path("entries").forEach(loaded::add);
            for(int i=0;i<loaded.size();){
                var step=loaded.get(i);int end=i+1;
                if("SECURITY_EVENT".equals(step.path("kind").asText())&&"HTTP_REQUEST".equals(step.path("details").path("event_type").asText()))
                    while(end<loaded.size()&&sameRequestGroup(step,loaded.get(end)))end++;
                var card=new VBox(5,label(time(step.path("occurred_at"))+ (end>i+1?" → "+time(loaded.get(end-1).path("occurred_at"))+" · "+(end-i)+" request trong phần log đã tải":"")+" · "+step.path("kind").asText()),label(describe(step)));
                card.getStyleClass().add("note-card");
                if(end>i+1){var original=new TextArea();original.setEditable(false);original.setPrefRowCount(5);var text=new StringBuilder();for(int n=i;n<end;n++)text.append(loaded.get(n).toPrettyString()).append('\n');original.setText(text.toString());var details=new TitledPane("Xem từng sự kiện gốc đã tải",original);details.setExpanded(false);card.getChildren().add(details);}
                entries.getChildren().add(card);i=end;
            }
            if(loaded.isEmpty())entries.getChildren().add(label("Chưa có hành trình còn lưu cho ca này. Không suy ra không có hành vi."));
        }));
    }
    private static boolean sameRequestGroup(JsonNode a,JsonNode b){
        if(!a.path("kind").equals(b.path("kind")))return false;
        for(String key:List.of("event_type","action","route_group","http_method","http_status","actor_user_id","session_reference","source_ip","outcome"))if(!a.path("details").path(key).equals(b.path("details").path(key)))return false;
        return true;
    }
    private static String describe(JsonNode item){
        var d=item.path("details");
        if("MODEL_SHADOW".equals(item.path("kind").asText()))return "AI candidate / SHADOW: "+d.path("recommendation").asText("Chưa có kết quả")+" · "+d.path("status").asText()+"\nChỉ phân tích; không tự chặn hoặc giữ thao tác. Manifest "+d.path("model_manifest_sha256").asText();
        if("MODEL".equals(item.path("kind").asText()))return "AI: "+d.path("decision").asText()+" · "+d.path("operation").asText()+"\nModel "+d.path("model_version").asText()+" · mode "+d.path("mode").asText()+" · kết quả "+d.path("outcome").asText()+"\nLý do: "+d.path("reasons_json").asText()+"\nTạm giữ thao tác, xác minh và chặn IP là các hành động khác nhau.";
        if("WORKFLOW".equals(item.path("kind").asText()))return "SOC: "+d.path("action").asText()+" · actor "+d.path("actor_user_id").asText("hệ thống")+"\n"+d.path("detail").asText("");
        return d.path("actor_name").asText("Chưa ghi nhận tài khoản xác thực")+" · "+d.path("event_type").asText()+" / "+d.path("action").asText()+" · "+d.path("outcome").asText()
                +"\nNhóm endpoint: "+d.path("route_group").asText("chưa ghi nhận")+" · "+d.path("http_method").asText("")+" · HTTP "+d.path("http_status").asText("—")+" · IP "+d.path("source_ip").asText("chưa ghi nhận")
                +"\nPhiên: "+d.path("session_reference").asText("chưa ghi nhận")+" · "+("DIRECT".equals(item.path("association").asText())?"Bằng chứng liên kết trực tiếp":"Ngữ cảnh tài khoản liên quan")+" · event "+item.path("id").asText();
    }
    private static String time(JsonNode node){try{String text=node.asText();var date=text.endsWith("Z")?Instant.parse(text).atZone(ZoneId.of("Asia/Ho_Chi_Minh")):LocalDateTime.parse(text).atOffset(ZoneOffset.UTC).atZoneSameInstant(ZoneId.of("Asia/Ho_Chi_Minh"));return DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss").format(date);}catch(RuntimeException e){return node.asText("Chưa ghi nhận thời gian");}}
    public void dispose(){disposed=true;generation++;if(request!=null)request.cancel(true);}
    private static Label label(String text){var l=new Label(text);l.setWrapText(true);return l;}
    private static String message(Throwable e){while(e.getCause()!=null)e=e.getCause();return e.getMessage()==null?"Lỗi dữ liệu":e.getMessage();}
}
