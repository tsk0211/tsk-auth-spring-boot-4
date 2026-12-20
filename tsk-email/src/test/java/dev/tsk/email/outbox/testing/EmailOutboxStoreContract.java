package dev.tsk.email.outbox.testing;

import dev.tsk.email.outbox.BounceType;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.OutboxEntry;
import dev.tsk.email.outbox.OutboxStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The behaviour every {@link EmailOutboxStore} must have. Each store's test extends this and supplies an empty store.
 * Times are whole milliseconds, as {@code EmailOutbox} passes them.
 */
public abstract class EmailOutboxStoreContract {

    protected static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
    protected static final Duration LEASE = Duration.ofMinutes(2);

    protected EmailOutboxStore store;

    /** An empty store. Called before each test. */
    protected abstract EmailOutboxStore newStore();

    /** Whether sent entries can still be found (the in-memory store drops them). */
    protected boolean keepsSentEntries() {
        return true;
    }

    @BeforeEach
    void freshStore() {
        store = newStore();
    }

    protected static OutboxEntry entry(String subject, Instant at) {
        return OutboxEntry.pending(UUID.randomUUID().toString(), "{\"v\":1,\"s\":\"" + subject + "\"}", "VERIFY_EMAIL",
                subject, "a***@example.com", at);
    }

    @Test
    void claimsDueEntriesOldestFirstAndLeasesThem() {
        OutboxEntry a = entry("a", T0);
        OutboxEntry b = entry("b", T0.plusSeconds(1));
        OutboxEntry later = entry("later", T0.plusSeconds(60));
        assertThat(store.add(b)).isTrue();
        assertThat(store.add(a)).isTrue();
        assertThat(store.add(later)).isTrue();

        List<OutboxEntry> claimed = store.claimDue(T0.plusSeconds(5), 10, LEASE);

        assertThat(claimed).extracting(OutboxEntry::id).containsExactly(a.id(), b.id());
        assertThat(claimed).allSatisfy(e -> {
            assertThat(e.status()).isEqualTo(OutboxStatus.SENDING);
            assertThat(e.leaseUntil()).isEqualTo(T0.plusSeconds(5).plus(LEASE));
            assertThat(e.payload()).isNotNull();
            assertThat(e.type()).isEqualTo("VERIFY_EMAIL");
        });
        assertThat(store.claimDue(T0.plusSeconds(5), 10, LEASE)).isEmpty();
    }

    @Test
    void countsWhatIsWaitingOrBeingSent() {
        for (String s : List.of("a", "b", "c", "d")) store.add(entry(s, T0));
        OutboxEntry sent = store.claimDue(T0, 1, LEASE).get(0);
        store.markSent(sent.id(), sent.leaseUntil(), T0);
        OutboxEntry dead = store.claimDue(T0, 1, LEASE).get(0);
        store.markDead(dead.id(), dead.leaseUntil(), 1, "x", T0);
        store.claimDue(T0, 1, LEASE);                       // one in flight, one still pending

        assertThat(store.countWaiting()).isEqualTo(2);
    }

    @Test
    void respectsTheLimit() {
        for (int i = 0; i < 5; i++) store.add(entry("m" + i, T0.plusMillis(i)));
        assertThat(store.claimDue(T0.plusSeconds(1), 2, LEASE)).hasSize(2);
        assertThat(store.claimDue(T0.plusSeconds(1), 10, LEASE)).hasSize(3);
    }

    @Test
    void anExpiredLeaseMakesTheEntryDueAgainAndTheOldClaimLosesIt() {
        store.add(entry("a", T0));
        OutboxEntry first = store.claimDue(T0, 1, LEASE).get(0);

        assertThat(store.claimDue(T0.plus(LEASE).minusMillis(1), 1, LEASE)).isEmpty();
        OutboxEntry second = store.claimDue(T0.plus(LEASE), 1, LEASE).get(0);
        assertThat(second.id()).isEqualTo(first.id());

        assertThat(store.markSent(first.id(), first.leaseUntil(), T0.plus(LEASE))).isFalse();
        assertThat(store.markRetry(first.id(), first.leaseUntil(), 1, T0, "x", T0)).isFalse();
        assertThat(store.markDead(first.id(), first.leaseUntil(), 1, "x", T0)).isFalse();
        assertThat(store.markSent(second.id(), second.leaseUntil(), T0.plus(LEASE))).isTrue();
    }

    @Test
    void sentClearsThePayloadAndIsNeverClaimedAgain() {
        OutboxEntry e = entry("a", T0);
        store.add(e);
        OutboxEntry c = store.claimDue(T0, 1, LEASE).get(0);
        assertThat(store.markSent(c.id(), c.leaseUntil(), T0.plusSeconds(1))).isTrue();

        assertThat(store.claimDue(T0.plus(Duration.ofDays(1)), 10, LEASE)).isEmpty();
        if (keepsSentEntries()) {
            OutboxEntry sent = store.find(e.id()).orElseThrow();
            assertThat(sent.status()).isEqualTo(OutboxStatus.SENT);
            assertThat(sent.payload()).isNull();
        } else {
            assertThat(store.find(e.id())).isEmpty();
        }
    }

    @Test
    void retryWaitsForItsTimeAndKeepsTheError() {
        OutboxEntry e = entry("a", T0);
        store.add(e);
        OutboxEntry c = store.claimDue(T0, 1, LEASE).get(0);
        assertThat(store.markRetry(c.id(), c.leaseUntil(), 1, T0.plusSeconds(30), "smtp: MailSendException", T0)).isTrue();

        OutboxEntry waiting = store.find(e.id()).orElseThrow();
        assertThat(waiting.status()).isEqualTo(OutboxStatus.PENDING);
        assertThat(waiting.attempts()).isEqualTo(1);
        assertThat(waiting.lastError()).isEqualTo("smtp: MailSendException");
        assertThat(waiting.payload()).isEqualTo(e.payload());

        assertThat(store.claimDue(T0.plusSeconds(29), 10, LEASE)).isEmpty();
        assertThat(store.claimDue(T0.plusSeconds(30), 10, LEASE)).extracting(OutboxEntry::attempts).containsExactly(1);
    }

    @Test
    void deadEntriesAreListedNewestFirstAndCanBeRequeued() {
        OutboxEntry a = entry("a", T0);
        OutboxEntry b = entry("b", T0);
        store.add(a);
        store.add(b);
        for (OutboxEntry c : store.claimDue(T0, 10, LEASE)) {
            Instant at = c.id().equals(a.id()) ? T0.plusSeconds(1) : T0.plusSeconds(2);
            assertThat(store.markDead(c.id(), c.leaseUntil(), 6, "gave up", at)).isTrue();
        }

        assertThat(store.findDead(10)).extracting(OutboxEntry::id).containsExactly(b.id(), a.id());
        assertThat(store.findDead(1)).hasSize(1);
        assertThat(store.claimDue(T0.plus(Duration.ofDays(1)), 10, LEASE)).isEmpty();

        assertThat(store.requeue(a.id(), T0.plusSeconds(10))).isTrue();
        assertThat(store.requeue(a.id(), T0.plusSeconds(10))).isFalse();
        OutboxEntry again = store.claimDue(T0.plusSeconds(10), 10, LEASE).get(0);
        assertThat(again.id()).isEqualTo(a.id());
        assertThat(again.attempts()).isZero();
        assertThat(again.payload()).isEqualTo(a.payload());
    }

    @Test
    void aHardBounceStopsAnUnsentEntry() {
        OutboxEntry e = entry("a", T0);
        store.add(e);

        assertThat(store.recordBounce(e.id(), BounceType.HARD, "550 no such user", T0.plusSeconds(1))).isTrue();

        OutboxEntry b = store.find(e.id()).orElseThrow();
        assertThat(b.status()).isEqualTo(OutboxStatus.DEAD);
        assertThat(b.bounceType()).isEqualTo(BounceType.HARD);
        assertThat(b.bounceReason()).isEqualTo("550 no such user");
        assertThat(store.claimDue(T0.plus(Duration.ofDays(1)), 10, LEASE)).isEmpty();
    }

    @Test
    void aBounceOnASentEntryIsRecorded() {
        if (!keepsSentEntries()) return;
        OutboxEntry e = entry("a", T0);
        store.add(e);
        OutboxEntry c = store.claimDue(T0, 1, LEASE).get(0);
        store.markSent(c.id(), c.leaseUntil(), T0);

        assertThat(store.recordBounce(e.id(), BounceType.COMPLAINT, "spam", T0.plusSeconds(5))).isTrue();

        OutboxEntry b = store.find(e.id()).orElseThrow();
        assertThat(b.status()).isEqualTo(OutboxStatus.SENT);
        assertThat(b.bounceType()).isEqualTo(BounceType.COMPLAINT);
        assertThat(store.recordBounce("no-such-id", BounceType.HARD, "x", T0)).isFalse();
    }

    @Test
    void longErrorsAreCut() {
        OutboxEntry e = entry("a", T0);
        store.add(e);
        OutboxEntry c = store.claimDue(T0, 1, LEASE).get(0);
        store.markRetry(c.id(), c.leaseUntil(), 1, T0, "x".repeat(500), T0);
        assertThat(store.find(e.id()).orElseThrow().lastError()).hasSize(OutboxEntry.MAX_ERROR_LENGTH);
    }

    @Test
    void purgeRemovesOnlyOldFinishedEntries() {
        OutboxEntry oldDead = entry("old", T0);
        OutboxEntry newDead = entry("new", T0);
        OutboxEntry waiting = entry("waiting", T0);
        store.add(oldDead);
        store.add(newDead);
        for (OutboxEntry c : store.claimDue(T0, 10, LEASE)) {
            Instant at = c.id().equals(oldDead.id()) ? T0.plusSeconds(1) : T0.plus(Duration.ofDays(10));
            store.markDead(c.id(), c.leaseUntil(), 6, "x", at);
        }
        store.add(waiting);

        assertThat(store.purgeFinishedBefore(T0.plus(Duration.ofDays(1)))).isEqualTo(1);

        assertThat(store.find(oldDead.id())).isEmpty();
        assertThat(store.find(newDead.id())).isPresent();
        assertThat(store.find(waiting.id())).isPresent();
    }

    @Test
    void concurrentWorkersNeverClaimTheSameEntryTwice() throws Exception {
        int entries = 40;
        for (int i = 0; i < entries; i++) store.add(entry("m" + i, T0.plusMillis(i)));
        Set<String> claimed = ConcurrentHashMap.newKeySet();
        List<String> duplicates = Collections.synchronizedList(new ArrayList<>());
        int workers = 4;
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CountDownLatch go = new CountDownLatch(1);
        try {
            for (int w = 0; w < workers; w++) {
                pool.execute(() -> {
                    try {
                        go.await();
                        List<OutboxEntry> batch;
                        do {
                            batch = store.claimDue(T0.plusSeconds(1), 3, LEASE);
                            for (OutboxEntry e : batch) {
                                if (!claimed.add(e.id())) duplicates.add(e.id());
                                store.markSent(e.id(), e.leaseUntil(), T0.plusSeconds(1));
                            }
                        } while (!batch.isEmpty());
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
            }
            go.countDown();
        } finally {
            pool.shutdown();
            assertThat(pool.awaitTermination(60, TimeUnit.SECONDS)).isTrue();
        }
        assertThat(duplicates).isEmpty();
        assertThat(claimed).hasSize(entries);
    }
}
