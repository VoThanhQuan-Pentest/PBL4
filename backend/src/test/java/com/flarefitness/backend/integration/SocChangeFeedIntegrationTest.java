package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;

import com.flarefitness.backend.service.siem.SocChangeFeed;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.concurrent.*;

@SpringBootTest(properties = {"soc.events.enabled=true", "soc.events.dispatch-interval-ms=600000"})
class SocChangeFeedIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired SocChangeFeed feed;
    @Autowired PlatformTransactionManager manager;

    @Test
    void commitReorderingAndRollbackNeverSkipACommittedChange() throws Exception {
        var before = feed.watermark();
        var written = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        try (var executor = Executors.newSingleThreadExecutor()) {
            Future<?> first =
                    executor.submit(
                            () ->
                                    new TransactionTemplate(manager)
                                            .executeWithoutResult(
                                                    tx -> {
                                                        feed.record("INCIDENT", "late-commit", 1);
                                                        written.countDown();
                                                        try {
                                                            if (!release.await(
                                                                    10, TimeUnit.SECONDS))
                                                                throw new IllegalStateException(
                                                                        "Fixture timeout");
                                                        } catch (InterruptedException e) {
                                                            throw new IllegalStateException(e);
                                                        }
                                                    }));
            assertThat(written.await(5, TimeUnit.SECONDS)).isTrue();
            new TransactionTemplate(manager)
                    .executeWithoutResult(tx -> feed.record("INCIDENT", "early-commit", 1));
            feed.dispatch();
            var early = feed.after(before.cursor());
            assertThat(early.reset()).isFalse();
            assertThat(early.changes())
                    .extracting(SocChangeFeed.Change::resourceId)
                    .containsExactly("early-commit");
            String cursor = early.watermark().epoch() + ":" + early.changes().getFirst().sequence();
            release.countDown();
            first.get(5, TimeUnit.SECONDS);
            feed.dispatch();
            assertThat(feed.after(cursor).changes())
                    .extracting(SocChangeFeed.Change::resourceId)
                    .containsExactly("late-commit");
        } finally {
            release.countDown();
        }
        var mark = feed.watermark();
        new TransactionTemplate(manager)
                .executeWithoutResult(
                        tx -> {
                            feed.record("INCIDENT", "rolled-back", 1);
                            tx.setRollbackOnly();
                        });
        feed.dispatch();
        assertThat(feed.after(mark.cursor()).changes()).isEmpty();
    }

    @Test
    void missingFutureEpochAndOverflowCursorsRequireFreshSnapshots() {
        assertThat(feed.after(null).reset()).isTrue();
        assertThat(feed.after("00000000-0000-0000-0000-000000000000:0").reset()).isTrue();
        var before = feed.watermark();
        new TransactionTemplate(manager)
                .executeWithoutResult(
                        tx -> {
                            for (int n = 0; n < 65; n++)
                                feed.record("INCIDENT", "overflow-" + n, 1);
                        });
        feed.dispatch();
        assertThat(feed.after(before.cursor()).reset()).isTrue();
    }
}
