package com.flarefitness.monitor.api;

import javafx.application.Platform;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/** One private authenticated SSE connection; bounded framing and coalesced REST reconciliation. */
public final class SocInvalidationClient implements AutoCloseable {
    private final SiemApiClient api;
    private final Supplier<CompletableFuture<?>> refresh;
    private final AtomicBoolean dirty = new AtomicBoolean(), refreshing = new AtomicBoolean();
    private final ScheduledExecutorService watchdog =
            Executors.newSingleThreadScheduledExecutor(
                    r -> {
                        var t = new Thread(r, "soc-stream-idle");
                        t.setDaemon(true);
                        return t;
                    });
    private volatile boolean closed;
    private volatile InputStream body;
    private volatile long lastRead = System.nanoTime();
    private volatile CompletableFuture<?> pending;
    private final Thread worker;

    public SocInvalidationClient(SiemApiClient api, Supplier<CompletableFuture<?>> refresh) {
        this.api = api;
        this.refresh = refresh;
        worker = Thread.ofVirtual().name("soc-stream-reader").unstarted(this::run);
        watchdog.scheduleAtFixedRate(
                () -> {
                    if (System.nanoTime() - lastRead > TimeUnit.SECONDS.toNanos(45)) closeBody();
                },
                5,
                5,
                TimeUnit.SECONDS);
        worker.start();
    }

    private void signal() {
        dirty.set(true);
        if (refreshing.compareAndSet(false, true)) Platform.runLater(this::reconcile);
    }

    private void reconcile() {
        if (closed) {
            refreshing.set(false);
            return;
        }
        dirty.set(false);
        CompletableFuture<?> work;
        try {
            work = refresh.get();
        } catch (Exception error) {
            work = CompletableFuture.failedFuture(error);
        }
        work.whenComplete(
                (value, error) ->
                        Platform.runLater(
                                () -> {
                                    if (dirty.get()) {
                                        reconcile();
                                        return;
                                    }
                                    refreshing.set(false);
                                    if (dirty.get() && refreshing.compareAndSet(false, true))
                                        reconcile();
                                }));
    }

    private void run() {
        String cursor = null;
        int delay = 1;
        while (!closed) {
            try {
                if (cursor == null) {
                    var mark = api.v2Read("/events/watermark").get(15, TimeUnit.SECONDS);
                    if (!mark.path("epoch").asText().matches("[0-9a-f-]{36}")
                            || !mark.path("sequence").isIntegralNumber()) return;
                    cursor = mark.path("epoch").asText() + ":" + mark.path("sequence").asLong();
                    signal();
                }
                var connection = api.invalidations(cursor);
                pending = connection;
                var response = connection.get(12, TimeUnit.SECONDS);
                pending = null;
                body = response.body();
                lastRead = System.nanoTime();
                if (response.statusCode() == 401 || response.statusCode() == 403) {
                    api.expireStreamSession();
                    return;
                }
                if (response.statusCode() == 404)
                    return; // Older/disabled server: the existing REST fallback remains active.
                if (response.statusCode() != 200
                        || !response.headers()
                                .firstValue("Content-Type")
                                .orElse("")
                                .startsWith("text/event-stream"))
                    throw new IOException("Stream unavailable");
                delay = 1;
                try (var reader = new InputStreamReader(body, StandardCharsets.UTF_8)) {
                    StringBuilder line = new StringBuilder();
                    String event = "", id = "";
                    int frame = 0, value;
                    while (!closed && (value = reader.read()) != -1) {
                        lastRead = System.nanoTime();
                        if (++frame > 8192) throw new IOException("Stream frame budget");
                        if (value == '\r') continue;
                        if (value != '\n') {
                            line.append((char) value);
                            continue;
                        }
                        String text = line.toString();
                        line.setLength(0);
                        if (text.isEmpty()) {
                            if (event.equals("auth-expired")) {
                                api.expireStreamSession();
                                return;
                            }
                            if ((event.equals("change") || event.equals("reset"))
                                    && id.matches("[0-9a-f-]{36}:[0-9]{1,18}")) {
                                if (!id.equals(cursor) || event.equals("reset")) {
                                    cursor = id;
                                    signal();
                                }
                            }
                            event = "";
                            id = "";
                            frame = 0;
                        } else if (text.startsWith("event:")) event = text.substring(6).trim();
                        else if (text.startsWith("id:")) id = text.substring(3).trim();
                    }
                } finally {
                    body = null;
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception unavailable) {
                Throwable cause = unavailable;
                while (cause.getCause() != null) cause = cause.getCause();
                if (cause instanceof SiemApiException error
                        && (error.getStatusCode() == 401
                                || error.getStatusCode() == 403
                                || error.getStatusCode() == 404)) return;
            } finally {
                closeBody();
                var future = pending;
                if (future != null) future.cancel(true);
                pending = null;
            }
            if (!closed)
                try {
                    Thread.sleep(ThreadLocalRandom.current().nextLong(500L, 1000L * delay + 501));
                    delay = Math.min(30, delay * 2);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return;
                }
        }
    }

    private void closeBody() {
        var stream = body;
        body = null;
        if (stream != null)
            try {
                stream.close();
            } catch (IOException ignored) {
            }
    }

    @Override
    public void close() {
        if (closed) return;
        closed = true;
        closeBody();
        var future = pending;
        if (future != null) future.cancel(true);
        watchdog.shutdownNow();
        worker.interrupt();
    }
}
