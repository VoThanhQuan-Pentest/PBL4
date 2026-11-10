package com.flarefitness.backend.controller;

import com.flarefitness.backend.service.siem.*;
import java.time.LocalDateTime;
import java.util.Map;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/siem")
public class SiemWorkspaceReadController {
    private final SiemConsolidatedQueueService queue;
    private final SiemWorkspaceReadService read;
    public SiemWorkspaceReadController(SiemConsolidatedQueueService queue,SiemWorkspaceReadService read){this.queue=queue;this.read=read;}
    @GetMapping(value="/investigation-queue",params="view=CONSOLIDATED")
    public SiemConsolidatedQueueService.Page queue(@RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="50") int size,
            @RequestParam(required=false,name="q") String q,@RequestParam(required=false) String status,
            @RequestParam(required=false) String severity,@RequestParam(required=false) String classification,
            @RequestParam(defaultValue="OPEN") String scope,@RequestParam(defaultValue="PRIORITY") String sort,
            @RequestParam(defaultValue="ALL") SiemConsolidatedQueueService.Source source,
            @RequestParam(defaultValue="false") boolean mine,@RequestParam(required=false) String cursor,
            @RequestParam(required=false) @DateTimeFormat(iso=DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required=false) @DateTimeFormat(iso=DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,Authentication auth){
        return queue.list(new SiemConsolidatedQueueService.Query(page,size,q,status,severity,classification,scope,sort,from,to,mine,source),cursor,auth);
    }
    @GetMapping("/rules-catalog") public Map<String,Object> rules(Authentication auth){return read.rules(auth);}
    @GetMapping("/ai-summary") public Map<String,Object> ai(
            @RequestParam(required=false) @DateTimeFormat(iso=DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required=false) @DateTimeFormat(iso=DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,Authentication auth){return read.aiSummary(from,to,auth);}
    @GetMapping("/incidents/{id}/journey") public Map<String,Object> journey(@PathVariable String id,@RequestParam(required=false) String cursor,Authentication auth){return read.journey(id,cursor,auth);}
}
