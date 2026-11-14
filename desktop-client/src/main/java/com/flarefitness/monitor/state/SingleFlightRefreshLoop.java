package com.flarefitness.monitor.state;

import javafx.application.Platform;

import java.util.concurrent.*;
import java.util.function.Supplier;

/** The next tick is scheduled only after the prior asynchronous wave completes. */
public final class SingleFlightRefreshLoop implements AutoCloseable {
    private final ScheduledExecutorService timer =
            Executors.newSingleThreadScheduledExecutor(
                    r -> {
                        var t = new Thread(r, "soc-refresh-loop");
                        t.setDaemon(true);
                        return t;
                    });
    private final Supplier<CompletableFuture<?>> wave;
    private final long interval;
    private volatile boolean closed;
    private long delay;

    public SingleFlightRefreshLoop(long intervalMillis, Supplier<CompletableFuture<?>> wave) {
        this.interval = intervalMillis;
        this.delay = intervalMillis;
        this.wave = wave;
    }

    public void start() {
        schedule();
    }

    private void schedule() {
        if (closed) return;
        try {
            timer.schedule(
                    () ->
                            Platform.runLater(
                                    () -> {
                                        if (closed) return;
                                        CompletableFuture<?> task;
                                        try {
                                            task = wave.get();
                                        } catch (Throwable e) {
                                            task = CompletableFuture.failedFuture(e);
                                        }
                                        task.whenComplete(
                                                (value, error) -> {
                                                    delay =
                                                            error == null
                                                                    ? interval
                                                                    : Math.min(
                                                                            30000,
                                                                            Math.max(
                                                                                    interval,
                                                                                    delay * 2));
                                                    schedule();
                                                });
                                    }),
                    delay,
                    TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException ignored) {
        }
    }

    @Override
    public void close() {
        closed = true;
        timer.shutdownNow();
    }
}
