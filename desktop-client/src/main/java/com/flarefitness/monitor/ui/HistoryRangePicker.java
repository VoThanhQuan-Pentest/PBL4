package com.flarefitness.monitor.ui;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.function.Consumer;
import javafx.event.ActionEvent;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.util.StringConverter;

/** Past-only calendar range; duration is not capped. API values are UTC. */
public final class HistoryRangePicker extends HBox {
    public record Range(LocalDateTime from,LocalDateTime to) { }
    private static final ZoneId ZONE=ZoneId.of("Asia/Ho_Chi_Minh");
    private static final DateTimeFormatter DATE=DateTimeFormatter.ofPattern("dd/MM/uuuu").withResolverStyle(java.time.format.ResolverStyle.STRICT);
    private static final DateTimeFormatter DISPLAY=DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm");
    private final Button button=new Button("Khoảng thời gian · toàn bộ lịch sử");
    private final Consumer<Range> changed;
    private Range value=new Range(null,null);
    public HistoryRangePicker(Consumer<Range> changed){
        this.changed=changed;getChildren().add(button);button.getStyleClass().add("secondary-button");button.setOnAction(e->open());
        button.setAccessibleText("Chọn khoảng thời gian lịch sử, không chọn tương lai");
    }
    public Range range(){return value;}
    public void setRange(LocalDateTime from,LocalDateTime to){
        value=new Range(from,to);
        button.setText(from==null?"Khoảng thời gian · toàn bộ lịch sử":DISPLAY.format(from.atOffset(ZoneOffset.UTC).atZoneSameInstant(ZONE))+" → "+DISPLAY.format(to.atOffset(ZoneOffset.UTC).atZoneSameInstant(ZONE))+" (VN)");
    }
    public void clear(){setRange(null,null);}
    private void apply(LocalDateTime from,LocalDateTime to){setRange(from,to);changed.accept(value);}
    private void open(){
        var dialog=new Dialog<Range>();dialog.setTitle("Khoảng thời gian · giờ Việt Nam");
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.APPLY,ButtonType.CANCEL);
        LocalDateTime now=LocalDateTime.now(ZONE);
        var initialFrom=value.from==null?now.minusDays(1):value.from.atOffset(ZoneOffset.UTC).atZoneSameInstant(ZONE).toLocalDateTime();
        var initialTo=value.to==null?now:value.to.atOffset(ZoneOffset.UTC).atZoneSameInstant(ZONE).toLocalDateTime();
        var start=datePicker(initialFrom.toLocalDate());var end=datePicker(initialTo.toLocalDate());
        var sh=spinner(23,initialFrom.getHour());var sm=spinner(59,initialFrom.getMinute());var eh=spinner(23,initialTo.getHour());var em=spinner(59,initialTo.getMinute());
        var error=new Label();error.getStyleClass().add("error-text");error.setWrapText(true);
        var all=new Button("Toàn bộ lịch sử");all.setOnAction(e->{dialog.setResult(new Range(null,null));dialog.close();});
        var presets=new HBox(8,all);
        for(int days:new int[]{1,7,30}){var b=new Button(days==1?"24 giờ":days+" ngày");b.setOnAction(e->{var t=LocalDateTime.now(ZoneOffset.UTC);dialog.setResult(new Range(t.minusDays(days),t));dialog.close();});presets.getChildren().add(b);}
        var today=new Button("Hôm nay");today.setOnAction(e->{dialog.setResult(new Range(LocalDate.now(ZONE).atStartOfDay(ZONE).withZoneSameInstant(ZoneOffset.UTC).toLocalDateTime(),LocalDateTime.now(ZoneOffset.UTC)));dialog.close();});presets.getChildren().add(today);
        var grid=new GridPane();grid.setHgap(8);grid.setVgap(10);grid.addRow(0,new Label("Từ ngày"),start,sh,new Label(":"),sm);grid.addRow(1,new Label("Đến ngày"),end,eh,new Label(":"),em);
        var content=new VBox(12,presets,grid,new Label("Có thể tra nhiều tháng/năm trước, trên dữ liệu còn lưu. Ngày: dd/MM/yyyy."),error);content.setPrefWidth(620);dialog.getDialogPane().setContent(content);
        final Range[] selected={null};
        dialog.getDialogPane().lookupButton(ButtonType.APPLY).addEventFilter(ActionEvent.ACTION,e->{
            try{
                LocalDate a=DATE.parse(start.getEditor().getText(),LocalDate::from),b=DATE.parse(end.getEditor().getText(),LocalDate::from);
                LocalDateTime f=a.atTime(number(sh,23),number(sm,59)),t=b.atTime(number(eh,23),number(em,59));
                if(a.getYear()<1000||!f.isBefore(t)||t.isAfter(LocalDateTime.now(ZONE)))throw new IllegalArgumentException();
                selected[0]=new Range(f.atZone(ZONE).withZoneSameInstant(ZoneOffset.UTC).toLocalDateTime(),t.atZone(ZONE).withZoneSameInstant(ZoneOffset.UTC).toLocalDateTime());
            }catch(RuntimeException invalid){error.setText("Khoảng thời gian không hợp lệ. Ngày bắt đầu phải trước ngày kết thúc và không được vượt hiện tại.");e.consume();}
        });
        dialog.setResultConverter(type->type==ButtonType.APPLY?selected[0]:null);
        dialog.showAndWait().ifPresent(r->apply(r.from,r.to));
    }
    private static DatePicker datePicker(LocalDate value){
        var picker=new DatePicker(value);picker.setConverter(new StringConverter<>(){public String toString(LocalDate d){return d==null?"":DATE.format(d);}public LocalDate fromString(String text){return LocalDate.parse(text,DATE);}});
        picker.setDayCellFactory(p->new DateCell(){@Override public void updateItem(LocalDate d,boolean empty){super.updateItem(d,empty);setDisable(empty||d==null||d.isAfter(LocalDate.now(ZONE)));}});return picker;
    }
    private static Spinner<Integer> spinner(int max,int value){var s=new Spinner<Integer>(0,max,value);s.setEditable(true);s.setPrefWidth(74);return s;}
    private static int number(Spinner<Integer> s,int max){int value=Integer.parseInt(s.getEditor().getText());if(value<0||value>max)throw new IllegalArgumentException();return value;}
}
