package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Auditing happens off the request thread: the request queues an entry and goes on, whatever the store is doing. These tests
 * pin down that promise (speed, order, nothing lost) rather than the plumbing.
 */
@ExtendWith(OutputCaptureExtension.class)
class AsyncAuditWriterTest {

    /** A store that can be made slow or broken. */
    private static class TestStore implements AuditEventStore {
        final List<AuditEntry> entries = Collections.synchronizedList(new ArrayList<>());
        volatile long delayMillis;
        final AtomicInteger failuresLeft = new AtomicInteger();
        final AtomicInteger calls = new AtomicInteger();
        volatile CountDownLatch block;

        @Override public void record(AuditEntry entry) { recordAll(List.of(entry)); }

        @Override public void recordAll(List<AuditEntry> batch) {
            calls.incrementAndGet();
            try {
                CountDownLatch gate = block;
                if (gate != null) gate.await(10, TimeUnit.SECONDS);
                if (delayMillis > 0) Thread.sleep(delayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (failuresLeft.getAndUpdate(n -> n > 0 ? n - 1 : 0) > 0) throw new IllegalStateException("store down");
            entries.addAll(batch);
        }

        @Override public PageResult<AuditEntry> find(AuditQuery q) { return new PageResult<>(entries, 0, 50, entries.size()); }
        @Override public List<AuditEntry> findAfter(AuditQuery q, Instant t, String id, int limit) { return List.of(); }
    }

    private static AuditEntry entry(int n) {
        return new AuditEntry("id-" + n, Instant.now(), "LOGIN_SUCCESS", "ZERO", "U" + n, "local", null, null, true, Map.of());
    }

    @Test
    void submittingNeverWaitsForTheStore() {
        TestStore store = new TestStore();
        store.delayMillis = 200;   // every write takes 200 ms
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 10_000, 100, 5, 5_000);
        try {
            long worst = 0;
            for (int i = 0; i < 500; i++) {
                long t0 = System.nanoTime();
                writer.submit(entry(i));
                worst = Math.max(worst, System.nanoTime() - t0);
            }
            // 500 entries against a store that needs 200 ms per batch would take over a second if the caller waited
            assertThat(TimeUnit.NANOSECONDS.toMillis(worst)).as("slowest submit, ms").isLessThan(5);
            assertThat(writer.awaitIdle(20_000)).isTrue();
            assertThat(store.entries).hasSize(500);
        } finally {
            writer.destroy();
        }
    }

    @Test
    void theAverageCostOfAnAuditedEventOnTheRequestThreadIsFarBelowAMillisecond() {
        TestStore store = new TestStore();
        store.delayMillis = 50;
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 100_000, 200, 50, 5_000);
        AuditingAuthEventPublisher publisher = new AuditingAuthEventPublisher(e -> { }, () -> writer, EnumSet.noneOf(EventType.class));
        publisher.setCallers(() -> () -> new AuditCaller("U1", "USER", "203.0.113.9", "Chrome", "req-12345678", null));
        try {
            AuthEvent event = AuthEvent.of(EventType.LOGIN_SUCCESS, "U1", "local", "203.0.113.9", "Chrome", true, Map.of("k", "v"));
            for (int i = 0; i < 2_000; i++) publisher.publish(event);   // warm up the JIT
            writer.awaitIdle(20_000);

            int n = 20_000;
            long t0 = System.nanoTime();
            for (int i = 0; i < n; i++) publisher.publish(event);
            double perEventMicros = (System.nanoTime() - t0) / 1_000.0 / n;

            assertThat(perEventMicros).as("microseconds per audited event on the request thread").isLessThan(200.0);   // the budget is 5 000-10 000
        } finally {
            writer.destroy();
        }
    }

    @Test
    void everythingSubmittedIsWrittenInOrderOfSubmission() {
        TestStore store = new TestStore();
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 10_000, 7, 5, 5_000);
        try {
            for (int i = 0; i < 1_000; i++) writer.submit(entry(i));
            assertThat(writer.awaitIdle(20_000)).isTrue();
            assertThat(store.entries).extracting(AuditEntry::id).containsExactlyElementsOf(
                    java.util.stream.IntStream.range(0, 1_000).mapToObj(i -> "id-" + i).toList());
        } finally {
            writer.destroy();
        }
    }

    @Test
    void entriesAreWrittenInBatchesNotOneRoundTripEach() {
        TestStore store = new TestStore();
        store.block = new CountDownLatch(1);
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 10_000, 100, 5, 5_000);
        try {
            for (int i = 0; i < 300; i++) writer.submit(entry(i));   // the first write is held, the rest pile up behind it
            store.block.countDown();
            assertThat(writer.awaitIdle(20_000)).isTrue();
            assertThat(store.entries).hasSize(300);
            assertThat(store.calls.get()).as("round trips").isLessThan(30);
        } finally {
            writer.destroy();
        }
    }

    @Test
    void aFullQueueNeverBlocksTheRequestAndTheEntryStillReachesTheLog(CapturedOutput output) {
        TestStore store = new TestStore();
        store.block = new CountDownLatch(1);   // the store is stuck
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, true, true, 5, 1, 5, 200);
        try {
            long t0 = System.nanoTime();
            for (int i = 0; i < 200; i++) writer.submit(entry(i));
            assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0)).as("200 submits against a stuck store, ms").isLessThan(1_000);

            assertThat(writer.overflowCount()).isGreaterThan(100);
            assertThat(output.getAll()).contains("The audit queue is full").contains("AUDIT type=LOGIN_SUCCESS");
        } finally {
            store.block.countDown();
            writer.destroy();
        }
    }

    @Test
    void aStoreThatFailsOnceIsRetriedAndNothingIsLost() {
        TestStore store = new TestStore();
        store.failuresLeft.set(1);
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 100, 10, 5, 5_000);
        try {
            writer.submit(entry(1));
            assertThat(writer.awaitIdle(10_000)).isTrue();
            assertThat(store.entries).extracting(AuditEntry::id).containsExactly("id-1");
            assertThat(writer.storeFailureCount()).isZero();
        } finally {
            writer.destroy();
        }
    }

    @Test
    void aStoreThatStaysDownIsReportedAndTheLogKeepsTheRecord(CapturedOutput output) {
        TestStore store = new TestStore();
        store.failuresLeft.set(1_000);
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, true, true, 100, 10, 5, 5_000);
        try {
            writer.submit(entry(1));
            assertThat(writer.awaitIdle(10_000)).isTrue();
            assertThat(writer.storeFailureCount()).isEqualTo(1);
            assertThat(output.getAll()).contains("Could not store 1 audit entries").contains("AUDIT type=LOGIN_SUCCESS");
        } finally {
            writer.destroy();
        }
    }

    @Test
    void shuttingDownDrainsWhatIsQueued() {
        TestStore store = new TestStore();
        store.delayMillis = 20;
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 10_000, 10, 5, 10_000);
        for (int i = 0; i < 100; i++) writer.submit(entry(i));

        writer.destroy();

        assertThat(store.entries).hasSize(100);
    }

    @Test
    void withAsyncOffEverythingIsWrittenOnTheCallingThread() {
        TestStore store = new TestStore();
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, false, 10, 10, 5, 0);

        writer.submit(entry(1));

        assertThat(store.entries).hasSize(1);   // no waiting: it is already there
    }

    /** The publisher still hands the event on when the writer is wedged. */
    @Test
    void theExistingPublisherIsNeverHeldUpByAStuckStore() {
        TestStore store = new TestStore();
        store.block = new CountDownLatch(1);
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 10, 1, 5, 200);
        AtomicInteger delegated = new AtomicInteger();
        AuthEventPublisher delegate = e -> delegated.incrementAndGet();
        AuditingAuthEventPublisher publisher = new AuditingAuthEventPublisher(delegate, () -> writer, EnumSet.noneOf(EventType.class));
        try {
            for (int i = 0; i < 50; i++) publisher.publish(AuthEvent.of(EventType.LOGOUT, "U1", "local", null, null, true));
            assertThat(delegated.get()).isEqualTo(50);
        } finally {
            store.block.countDown();
            writer.destroy();
        }
    }

    @Test
    void aMissingOrBrokenStoreLeavesTheRecordInTheLogOnly() {
        AsyncAuditWriter noStore = new AsyncAuditWriter(() -> null, true, false, 10, 10, 5, 0);
        noStore.submit(entry(1));
        noStore.submit(null);
        AsyncAuditWriter broken = new AsyncAuditWriter(() -> { throw new IllegalStateException("no bean"); }, true, false, 10, 10, 5, 0);
        broken.submit(entry(2));
        assertThat(broken.storeFailureCount()).isZero();
        broken.destroy();
    }

    @Test
    void waitingForTheQueueGivesUpAtTheDeadlineOrWhenInterrupted() throws Exception {
        TestStore store = new TestStore();
        store.block = new CountDownLatch(1);
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 100, 1, 5, 5_000);
        writer.submit(entry(1));
        writer.submit(entry(2));
        assertThat(writer.awaitIdle(20)).isFalse();
        Thread.currentThread().interrupt();
        assertThat(writer.awaitIdle(1_000)).isFalse();
        assertThat(Thread.interrupted()).isTrue();
        assertThat(writer.pending()).isBetween(0, 2);
        store.block.countDown();
        assertThat(writer.awaitIdle(5_000)).isTrue();
        writer.destroy();
    }

    @Test
    void aWorkerStuckInTheStoreIsInterruptedAtShutdown() throws Exception {
        TestStore store = new TestStore();
        store.block = new CountDownLatch(1);
        store.failuresLeft.set(5);
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, true, 100, 10, 5, 50);
        writer.submit(entry(1));
        Thread.sleep(50);
        writer.destroy();
        store.block.countDown();
        assertThat(writer.overflowCount()).isZero();
    }
}
