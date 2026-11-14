package com.flarefitness.monitor.state;

import static org.junit.jupiter.api.Assertions.*;

import javafx.application.Platform;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

class SingleFlightRefreshLoopTest {
    @Test
    void waitsForAsyncCompletionBeforeSchedulingAnotherWaveAndStopsOnClose() throws Exception {
        Assumptions.assumeTrue(System.getenv("DISPLAY") != null);
        try {
            Platform.startup(() -> Platform.setImplicitExit(false));
        } catch (IllegalStateException started) {
            Platform.setImplicitExit(false);
        }
        var calls = new AtomicInteger();
        var entered = new CountDownLatch(1);
        var second = new CountDownLatch(1);
        var unfinished = new CompletableFuture<Void>();
        var loop =
                new SingleFlightRefreshLoop(
                        25,
                        () -> {
                            int n = calls.incrementAndGet();
                            entered.countDown();
                            if (n > 1) second.countDown();
                            return unfinished;
                        });
        try {
            loop.start();
            assertTrue(entered.await(3, TimeUnit.SECONDS));
            Thread.sleep(150);
            assertEquals(1, calls.get());
            unfinished.complete(null);
            assertTrue(second.await(3, TimeUnit.SECONDS));
            loop.close();
            int before = calls.get();
            Thread.sleep(150);
            assertEquals(before, calls.get());
        } finally {
            loop.close();
        }
    }
}
