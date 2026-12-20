package dev.tsk.auth.mailer.verification;

import dev.tsk.auth.core.port.EmailVerificationStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Hourly purge of long-expired tokens. Own daemon thread: no dependency on the app enabling {@code @EnableScheduling}. */
public class EmailVerificationCleanup implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(EmailVerificationCleanup.class);
    /** Keep expired rows a day so "expired" can still be told apart from "never existed" for recent tokens. */
    private static final Duration RETENTION = Duration.ofDays(1);

    private final ScheduledExecutorService scheduler;

    public EmailVerificationCleanup(EmailVerificationStore store) {
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tsk-auth-mailer-cleanup");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleWithFixedDelay(() -> {
            try {
                int removed = store.deleteExpiredBefore(Instant.now().minus(RETENTION));
                if (removed > 0) log.debug("[tsk-auth/mailer] Purged {} expired verification tokens", removed);
            } catch (RuntimeException e) {
                log.warn("[tsk-auth/mailer] Verification-token cleanup failed: {}", e.getClass().getSimpleName());
            }
        }, 5, 60, TimeUnit.MINUTES);
    }

    @Override
    public void close() {
        scheduler.shutdownNow();
    }
}
