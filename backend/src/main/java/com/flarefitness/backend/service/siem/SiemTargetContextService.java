package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.dto.siem.SiemDtos;
import java.net.URI;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/** Target context has independent provenance; related requests are never direct evidence. */
@Service
public class SiemTargetContextService {
    public record Reference(String index,String id) { }
    public record Target(String displayName,List<String> addresses,String provenance,List<Reference> evidenceRefs) { }
    private final String origin;
    public SiemTargetContextService(@Value("${siem.service.public-origin:}") String origin) {
        if(!origin.isBlank()) {
            URI uri=URI.create(origin);
            if(!Set.of("http","https").contains(uri.getScheme()) || uri.getHost()==null || uri.getUserInfo()!=null
                    || uri.getQuery()!=null || uri.getFragment()!=null || !Set.of("","/").contains(uri.getPath()))
                throw new IllegalArgumentException("SIEM service origin must be an HTTP(S) origin without credentials.");
        }
        this.origin=origin;
    }
    public Target resolve(SiemDtos.Incident incident,SiemEvidenceService.Aggregate direct,SiemEvidenceService.Aggregate related) {
        String name="flare-web".equals(incident.serviceId()) ? (origin.isBlank()?"Flare Fitness Web":URI.create(origin).getHost()) : incident.serviceId();
        for(var candidate:List.of(new Candidate(direct,"DIRECT"),new Candidate(related,"RELATED"))) {
            if(candidate.data()==null || !"AVAILABLE".equals(candidate.data().sourceStatus()))continue;
            LinkedHashSet<String> addresses=new LinkedHashSet<>();List<Reference> refs=new ArrayList<>();
            for(String field:List.of("destination.ip","server.ip","server.address")) {
                var group=candidate.data().groups().get(field);if(group==null)continue;
                for(var value:group.values()) {
                    String address=value.value();
                    if(address!=null && address.length()<=253 && address.matches("[A-Za-z0-9.:_-]+")) {
                        addresses.add(address);refs.add(new Reference(value.index(),value.id()));
                    }
                }
            }
            if(!addresses.isEmpty())return new Target(name,List.copyOf(addresses),candidate.provenance(),List.copyOf(refs));
        }
        if("flare-web".equals(incident.serviceId()))return new Target(name,
                origin.isBlank()?List.of():List.of(URI.create(origin).getHost()),"CONFIGURED",List.of());
        return new Target(name==null?"Chưa xác định dịch vụ":name,List.of(),"UNKNOWN",List.of());
    }
    private record Candidate(SiemEvidenceService.Aggregate data,String provenance) { }
}
