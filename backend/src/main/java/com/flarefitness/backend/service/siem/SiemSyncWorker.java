package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.*;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.*;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Bounded slices retain their PIT between polls; a restart replays the unfinished window idempotently. */
@Component
public class SiemSyncWorker {
    private static final Logger LOGGER=LoggerFactory.getLogger(SiemSyncWorker.class);
    private final SiemElasticGateway elastic;
    private final SiemAlertIngestionService ingestion;
    private final ObjectMapper json;
    private final AtomicBoolean running=new AtomicBoolean();
    private volatile Cursor cursor;
    private static final class Cursor {
        String pit;LocalDateTime from,to,latest;List<Object> sort=List.of();
    }
    public SiemSyncWorker(SiemElasticGateway elastic,SiemAlertIngestionService ingestion,ObjectMapper json){this.elastic=elastic;this.ingestion=ingestion;this.json=json;}
    @Scheduled(initialDelayString="${siem.initial-delay-ms:15000}",fixedDelayString="#{${siem.poll-interval-seconds:30} * 1000}")
    public void synchronize(){
        if(!elastic.isEnabled()||!running.compareAndSet(false,true))return;
        try {
            Cursor c=cursor;
            if(c==null){
                c=new Cursor();var now=LocalDateTime.now(ZoneOffset.UTC);var scanned=ingestion.scanUntil();var checkpoint=ingestion.checkpointTime();
                c.from=scanned!=null?scanned.minusMinutes(10):checkpoint!=null?checkpoint.minusMinutes(10):now.minusHours(24);
                c.to=c.from.plusHours(6).isBefore(now)?c.from.plusHours(6):now;c.latest=checkpoint;
                c.pit=elastic.openAlertPointInTime();cursor=c;
            }
            // Twenty pages per tick, at most 500 results per page. No checkpoint jumps over an unfinished window.
            long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(20);
            for(int page=0;page<20&&System.nanoTime()<deadline;page++){
                var batch=elastic.fetchAlertPage(c.pit,c.from,c.to,c.sort,500);
                if(!batch.alerts().isEmpty()){
                    var result=ingestion.ingest(batch.alerts());
                    if(result.latestEventTime()!=null&&(c.latest==null||result.latestEventTime().isAfter(c.latest)))c.latest=result.latestEventTime();
                    if(batch.nextSort()==null||batch.nextSort().isEmpty())throw new IllegalStateException("Alert page has no continuation key");
                    if(c.sort.equals(batch.nextSort()))throw new IllegalStateException("Alert cursor did not advance");
                    c.sort=batch.nextSort();
                }
                if(batch.alerts().size()<500){
                    ingestion.checkpointSuccess(c.latest,json.writeValueAsString(c.sort));ingestion.completedWindow(c.to);
                    elastic.closePointInTime(c.pit);cursor=null;return;
                }
            }
        }catch(Exception failure){
            Cursor c=cursor;cursor=null;if(c!=null)elastic.closePointInTime(c.pit);
            LOGGER.warn("SIEM synchronization failed exceptionType={}",failure.getClass().getSimpleName());
            ingestion.checkpointFailure("Alert synchronization failed; unfinished window will be retried.");
        }finally{running.set(false);}
    }
    public boolean catchingUp(){var c=cursor;var until=c==null?ingestion.scanUntil():c.to;return until!=null&&until.isBefore(LocalDateTime.now(ZoneOffset.UTC).minusMinutes(2));}
    @jakarta.annotation.PreDestroy void close(){var c=cursor;if(c!=null)elastic.closePointInTime(c.pit);}
}
