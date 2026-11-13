package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.entity.siem.IncidentNature;

/** Rule-authored classification based on the configured Elastic rule identity. */
public final class IncidentNatureClassifier {
    private IncidentNatureClassifier() { }

    public static IncidentNature fromElasticRule(String ruleId) {
        return "flare-lab-server-errors".equals(ruleId)
                ? IncidentNature.OPERATIONAL_ANOMALY : IncidentNature.ELASTIC_DETECTION;
    }

    public static IncidentNature merge(IncidentNature existing, IncidentNature incoming) {
        if (incoming == null || incoming == IncidentNature.UNKNOWN) {
            return existing == null ? IncidentNature.UNKNOWN : existing;
        }
        if (existing == null || existing == IncidentNature.UNKNOWN) return incoming;
        if (existing == incoming) return existing;
        return IncidentNature.MIXED_ANOMALY;
    }
}
