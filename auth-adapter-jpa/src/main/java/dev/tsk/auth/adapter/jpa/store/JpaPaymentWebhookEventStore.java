package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentWebhookEvent;
import dev.tsk.auth.adapter.jpa.repository.JpaPaymentWebhookEventRepository;
import dev.tsk.payments.port.WebhookEventStore;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;

import java.time.Duration;
import java.time.Instant;

/**
 * Seen gateway events in this database. A new event is claimed by inserting its row (the primary key stops a second
 * insert); a failed or stale claim is taken over through the row's version, so only one instance processes an event.
 */
public class JpaPaymentWebhookEventStore implements WebhookEventStore {

    private static final String PROCESSING = "PROCESSING";
    private static final String PROCESSED = "PROCESSED";
    private static final String FAILED = "FAILED";

    private final JpaPaymentWebhookEventRepository repo;

    public JpaPaymentWebhookEventStore(JpaPaymentWebhookEventRepository repo) {
        this.repo = repo;
    }

    @Override
    public boolean claim(String provider, String eventId, Instant now, Duration staleAfter) {
        String key = key(provider, eventId);
        JpaPaymentWebhookEvent row = repo.findById(key).orElse(null);
        if (row == null) {
            row = new JpaPaymentWebhookEvent();
            row.setId(key);
            row.setState(PROCESSING);
            row.setUpdatedAt(now);
            try {
                repo.saveAndFlush(row);
                return true;
            } catch (DataIntegrityViolationException | OptimisticLockingFailureException taken) {
                return false;
            }
        }
        boolean stale = PROCESSING.equals(row.getState()) && row.getUpdatedAt().plus(staleAfter).isBefore(now);
        if (!FAILED.equals(row.getState()) && !stale) return false;
        row.setState(PROCESSING);
        row.setError(null);
        row.setUpdatedAt(now);
        try {
            repo.saveAndFlush(row);
            return true;
        } catch (OptimisticLockingFailureException taken) {
            return false;
        }
    }

    @Override
    public void markProcessed(String provider, String eventId, Instant now) {
        set(provider, eventId, PROCESSED, null, now);
    }

    @Override
    public void markFailed(String provider, String eventId, String error, Instant now) {
        set(provider, eventId, FAILED, error, now);
    }

    private void set(String provider, String eventId, String state, String error, Instant now) {
        repo.findById(key(provider, eventId)).ifPresent(row -> {
            row.setState(state);
            row.setError(error == null || error.length() <= 200 ? error : error.substring(0, 200));
            row.setUpdatedAt(now);
            repo.saveAndFlush(row);
        });
    }

    private static String key(String provider, String eventId) {
        String key = provider + ":" + eventId;
        return key.length() <= 300 ? key : key.substring(0, 300);
    }
}
