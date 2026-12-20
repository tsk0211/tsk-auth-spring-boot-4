package dev.tsk.auth.audit.archive;

import dev.tsk.auth.core.port.AuditEventStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Looks, every so often, for months that have fallen out of the retention window and hands them to {@link AuditArchiver},
 * oldest first (so the months chain in order). The window is the current month plus the {@code months} before it: with 36 and
 * today in October 2026, October 2023 is the oldest month kept, and September 2023 and everything before it is due.
 *
 * <p>A month that fails stops the run (a later month must not be archived ahead of it), is reported in the log and as an
 * {@code AUDIT_ARCHIVED} event with {@code success=false}, and is tried again at the next check. Nothing is deleted for a month
 * that did not archive.
 */
public final class AuditRetentionJob {

    private static final Logger log = LoggerFactory.getLogger(AuditRetentionJob.class);

    private final AuditEventStore store;
    private final AuditArchiver archiver;
    private final int months;
    private final Duration startDelay;
    private final Duration checkInterval;
    private final Clock clock;
    private ScheduledExecutorService scheduler;

    public AuditRetentionJob(AuditEventStore store, AuditArchiver archiver, int months, Duration startDelay, Duration checkInterval, Clock clock) {
        if (months < 1) throw new IllegalArgumentException("retention.months must be at least 1");
        this.store = store;
        this.archiver = archiver;
        this.months = months;
        this.startDelay = startDelay;
        this.checkInterval = checkInterval;
        this.clock = clock;
    }

    /** Starts the schedule: the first check after the start delay, then one after every check interval. */
    public synchronized void start() {
        if (scheduler != null) return;
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tsk-auth-audit-retention");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleWithFixedDelay(this::runSafely, startDelay.toMillis(), Math.max(1_000, checkInterval.toMillis()), TimeUnit.MILLISECONDS);
    }

    public synchronized void stop() {
        if (scheduler != null) scheduler.shutdownNow();
        scheduler = null;
    }

    private void runSafely() {
        try {
            runOnce();
        } catch (RuntimeException e) {
            log.error("[tsk-auth/audit] Retention check failed (it will be tried again): {}", e.toString());
        }
    }

    /** The first month that is kept; every month before it is due. */
    public YearMonth oldestMonthKept() {
        return YearMonth.now(clock.withZone(ZoneOffset.UTC)).minusMonths(months);
    }

    /**
     * Archives every due month, oldest first, and says what happened to each. Stops at the first failure and rethrows it.
     */
    public synchronized List<String> runOnce() {
        List<String> done = new ArrayList<>();
        Optional<java.time.Instant> oldest = store.oldestOccurredAt();
        if (oldest.isEmpty()) return done;
        YearMonth kept = oldestMonthKept();
        for (YearMonth month = YearMonth.from(oldest.get().atZone(ZoneOffset.UTC)); month.isBefore(kept); month = month.plusMonths(1)) {
            AuditArchiver.Outcome outcome = archiver.archive(month);
            if (outcome != AuditArchiver.Outcome.NOTHING_TO_DO) done.add(month + ":" + outcome);
        }
        return done;
    }
}
