package com.flarefitness.backend.controller;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.flarefitness.backend.exception.BadRequestException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

class SiemControllerContractTest {
    private final SiemController controller = new SiemController(null, null, null, null, null, null);

    @ParameterizedTest
    @ValueSource(strings = {"queueTier", "queue_tier"})
    void rejectsRetiredQueueTierFilter(String parameter) {
        var request = new MockHttpServletRequest();
        request.setParameter(parameter, "L2");

        assertThatThrownBy(() -> controller.incidents(0, 50, null, null, null, null, null,
                null, null, null, false, false, null, null, null, request, null))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("Queue tiers");
    }
}
