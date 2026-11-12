package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class SecuritySessionContextTest {
    private static final String JTI = "4e86ad52-994e-4e6e-a39d-6bc9df3f8537";
    private static final Instant ISSUED = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void pseudonymIsStableDomainSeparatedAndScopedToBothActorAndRandomSession() {
        var first = SecuritySessionContext.fromVerifiedClaims("customer-1", JTI, ISSUED).orElseThrow();
        assertThat(first).isEqualTo(SecuritySessionContext.fromVerifiedClaims("customer-1", JTI, ISSUED).orElseThrow());
        assertThat(first.sessionPseudonym()).isEqualTo("6d85562bf642681245fe0c0595252e1488d50c96158b1c346000acc2e0478340");
        assertThat(first.sessionPseudonym()).matches("[0-9a-f]{64}").doesNotContain(JTI, "customer-1");
        assertThat(first.sessionIssuedAt()).isEqualTo(LocalDateTime.ofInstant(ISSUED, ZoneOffset.UTC));
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-2", JTI, ISSUED).orElseThrow().sessionPseudonym())
                .isNotEqualTo(first.sessionPseudonym());
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1",
                "4e86ad52-994e-4e6e-a39d-6bc9df3f8538", ISSUED).orElseThrow().sessionPseudonym())
                .isNotEqualTo(first.sessionPseudonym());
    }

    @Test
    void missingMalformedNonRandomOrFutureMetadataIsAbsent() {
        assertThat(SecuritySessionContext.fromVerifiedClaims(null, JTI, ISSUED)).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("", JTI, ISSUED)).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1", null, ISSUED)).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1", JTI.toUpperCase(), ISSUED)).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1", "00000000-0000-0000-0000-000000000000", ISSUED)).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1", JTI, null)).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1", JTI, Instant.now().plusSeconds(60))).isEmpty();
        assertThat(SecuritySessionContext.fromVerifiedClaims("customer-1", JTI, Instant.EPOCH)).isEmpty();
        assertThatThrownBy(() -> new SecuritySessionContext(JTI, LocalDateTime.now())).isInstanceOf(IllegalArgumentException.class);
    }
}
