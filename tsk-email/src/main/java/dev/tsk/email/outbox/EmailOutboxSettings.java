package dev.tsk.email.outbox;

import java.time.Duration;

/** How the {@link EmailOutbox} workers run. */
public record EmailOutboxSettings(int threads, int batchSize, Duration pollInterval, Duration lease, Duration retention) {
    public static final EmailOutboxSettings DEFAULT = new EmailOutboxSettings(2, 20, Duration.ofSeconds(5), Duration.ofMinutes(2), Duration.ofDays(7));

    public EmailOutboxSettings {
        if (threads < 1) throw new IllegalArgumentException("threads must be at least 1");
        if (batchSize < 1) throw new IllegalArgumentException("batch-size must be at least 1");
        if (pollInterval == null || pollInterval.isNegative() || pollInterval.isZero()) throw new IllegalArgumentException("poll-interval must be positive");
        if (lease == null || lease.compareTo(Duration.ofSeconds(30)) < 0) throw new IllegalArgumentException("lease must be at least 30s, longer than one send");
        if (retention == null || retention.isNegative()) throw new IllegalArgumentException("retention must not be negative");
    }
}
