package dev.tsk.payments.port;

import java.time.Duration;
import java.time.Instant;

/**
 * Makes webhooks idempotent. A provider delivers an event at least once; only the caller that claims it processes it.
 * A claim that failed, or that has been processing longer than {@code staleAfter} (the instance died), may be claimed again.
 */
public interface WebhookEventStore {

    boolean claim(String provider, String eventId, Instant now, Duration staleAfter);

    void markProcessed(String provider, String eventId, Instant now);

    void markFailed(String provider, String eventId, String error, Instant now);
}
