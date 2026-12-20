package dev.tsk.auth.audit;

import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Writes audit entries off the request thread. A request only builds its entry and calls {@link #submit}, which puts it on a
 * bounded queue and returns (microseconds, never I/O); one background thread takes entries off in batches, writes each as a
 * log line and then appends the batch to the store in a single round trip.
 *
 * <p>Nothing is lost silently:
 * <ul>
 *   <li>the log line is written <b>before</b> the store, so a store outage still leaves the record in the log;</li>
 *   <li>a failed batch is retried with a short back-off, then reported (the entries stay in the log);</li>
 *   <li>if the queue is full ({@code queue-size} entries behind) the request thread writes the log line itself, never
 *       waits, and the overflow is counted and reported;</li>
 *   <li>on shutdown the queue is drained (up to {@code shutdownWait}), and anything left is written inline.</li>
 * </ul>
 *
 * <p>Switched off ({@code async.enabled=false}) every entry is written on the calling thread instead.
 */
public class AsyncAuditWriter implements DisposableBean {

    private static final Logger audit = LoggerFactory.getLogger("tsk.auth.audit");
    @SuppressWarnings("java:S9436") // `audit` above is the dedicated tsk.auth.audit category; this one is for diagnostics
    private static final Logger log = LoggerFactory.getLogger(AsyncAuditWriter.class);

    private final Supplier<AuditEventStore> store;
    private final boolean writeLog;
    private final boolean async;
    private final int batchSize;
    private final long flushMillis;
    private final long shutdownWaitMillis;
    private final BlockingQueue<AuditEntry> queue;
    private final Thread worker;

    private final AtomicLong submitted = new AtomicLong();
    private final AtomicLong completed = new AtomicLong();
    private final AtomicLong overflowed = new AtomicLong();
    private final AtomicLong storeFailures = new AtomicLong();
    private volatile boolean running = true;
    private volatile long lastOverflowReport;

    public AsyncAuditWriter(Supplier<AuditEventStore> store, boolean writeLog, boolean async, int queueSize, int batchSize,
                            long flushMillis, long shutdownWaitMillis) {
        this.store = store;
        this.writeLog = writeLog;
        this.async = async;
        this.batchSize = Math.max(1, batchSize);
        this.flushMillis = Math.max(1, flushMillis);
        this.shutdownWaitMillis = Math.max(0, shutdownWaitMillis);
        this.queue = new ArrayBlockingQueue<>(Math.max(1, queueSize));
        if (async) {
            this.worker = new Thread(this::run, "tsk-auth-audit-writer");
            this.worker.setDaemon(true);
            this.worker.start();
        } else {
            this.worker = null;
        }
    }

    /** Queues {@code entry} for writing. Never blocks, never throws. */
    public void submit(AuditEntry entry) {
        if (entry == null) return;
        if (!async) {
            writeBatch(List.of(entry));
            return;
        }
        submitted.incrementAndGet();
        if (!running || !queue.offer(entry)) {
            // behind by a whole queue: keep the record in the log without waiting, and say so (at most every 10 seconds)
            overflowed.incrementAndGet();
            completed.incrementAndGet();
            logLine(entry);
            long now = System.currentTimeMillis();
            if (now - lastOverflowReport > 10_000) {
                lastOverflowReport = now;
                log.error("[tsk-auth/audit] The audit queue is full ({} behind): entries are written to the log only until it "
                        + "drains. {} so far. Raise tsk.auth.audit.async.queue-size or check the store.", queue.size(), overflowed.get());
            }
        }
    }

    /** Waits until everything submitted so far has been written (for tests and orderly shutdown). */
    public boolean awaitIdle(long timeoutMillis) {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        while (completed.get() < submitted.get()) {
            if (System.currentTimeMillis() > deadline) return false;
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    public int pending() { return queue.size(); }
    public long overflowCount() { return overflowed.get(); }
    public long storeFailureCount() { return storeFailures.get(); }

    private void run() {
        List<AuditEntry> batch = new ArrayList<>(batchSize);
        while (running || !queue.isEmpty()) {
            try {
                AuditEntry first = queue.poll(flushMillis, TimeUnit.MILLISECONDS);
                if (first == null) continue;
                batch.add(first);
                queue.drainTo(batch, batchSize - 1);
                writeBatch(batch);
                completed.addAndGet(batch.size());
                batch.clear();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (RuntimeException e) {
                log.error("[tsk-auth/audit] Audit writer error: {}", e.toString());
                completed.addAndGet(batch.size());
                batch.clear();
            }
        }
        // anything still queued after an interrupt is written here rather than dropped
        List<AuditEntry> rest = new ArrayList<>();
        queue.drainTo(rest);
        if (!rest.isEmpty()) {
            writeBatch(rest);
            completed.addAndGet(rest.size());
        }
    }

    private void writeBatch(List<AuditEntry> batch) {
        for (AuditEntry entry : batch) logLine(entry);
        AuditEventStore target;
        try {
            target = store.get();
        } catch (RuntimeException e) {
            log.error("[tsk-auth/audit] Audit store unavailable: {}", e.toString());
            return;
        }
        if (target == null) return;
        long backoff = 200;
        for (int attempt = 1; ; attempt++) {
            try {
                target.recordAll(batch);
                return;
            } catch (RuntimeException e) {
                if (attempt >= 3 || !async) {
                    storeFailures.addAndGet(batch.size());
                    log.error("[tsk-auth/audit] Could not store {} audit entries (they are in the log): {}", batch.size(), e.toString());
                    return;
                }
                try {
                    Thread.sleep(backoff);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    storeFailures.addAndGet(batch.size());
                    return;
                }
                backoff *= 4;
            }
        }
    }

    private void logLine(AuditEntry entry) {
        if (!writeLog) return;
        try {
            String line = AuditLine.format(entry);
            if (entry.success()) audit.info(line); else audit.warn(line);
        } catch (RuntimeException e) {
            log.error("[tsk-auth/audit] Could not log {} entry: {}", entry.type(), e.toString());
        }
    }

    @Override
    public void destroy() {
        running = false;
        if (worker == null) return;
        try {
            worker.join(shutdownWaitMillis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (worker.isAlive()) {
            worker.interrupt();
        }
    }
}
