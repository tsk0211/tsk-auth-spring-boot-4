package dev.tsk.payments.recurring;

import dev.tsk.payments.port.WebhookEventStore;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.verify.WebhookRejectedException;

import java.time.Clock;
import java.time.Duration;
import java.util.List;

/**
 * Default {@link RecurringWebhookHandler}. Unknown gateway: 404. Bad signature: 401. A signature older than the tolerance:
 * 400 (a replay). An event already processed is
 * answered at once; a listener failure marks it failed and is passed on, so the gateway retries it.
 */
public class TskRecurringWebhookHandler implements RecurringWebhookHandler {

    static final String PREFIX = "recurring:";

    private final RecurringProviders providers;
    private final List<TskRecurringListener> listeners;
    private final WebhookEventStore events;
    private final Duration staleAfter;
    private final Duration tolerance;
    private final Clock clock;

    public TskRecurringWebhookHandler(RecurringProviders providers, List<TskRecurringListener> listeners, WebhookEventStore events,
                                      Duration staleAfter, Duration tolerance, Clock clock) {
        this.providers = providers;
        this.listeners = listeners == null ? List.of() : List.copyOf(listeners);
        this.events = events;
        this.staleAfter = staleAfter == null ? Duration.ofMinutes(5) : staleAfter;
        this.tolerance = tolerance == null ? Duration.ofMinutes(5) : tolerance;
        this.clock = clock;
    }

    @Override
    public String handle(String providerId, WebhookRequest request) {
        RecurringProvider provider = providers.get(providerId)
                .orElseThrow(() -> new WebhookRejectedException(404, "unknown_provider"));
        RecurringEvent event;
        try {
            event = provider.parseWebhook(request);
        } catch (WebhookSignatureException e) {
            throw new WebhookRejectedException(401, "invalid_signature");
        }
        if (event == null || event.type() == RecurringEvent.Type.IGNORED) return "ignored";
        if (event.eventId() == null || event.eventId().isBlank()) throw new WebhookRejectedException(400, "missing_event_id");
        if (event.signedAt() != null && Duration.between(event.signedAt(), clock.instant()).abs().compareTo(tolerance) > 0) {
            throw new WebhookRejectedException(400, "stale_signature");
        }
        String key = PREFIX + event.eventId();
        if (!events.claim(provider.id(), key, clock.instant(), staleAfter)) return "duplicate";
        try {
            for (TskRecurringListener l : listeners) l.onEvent(provider.id(), event);
            events.markProcessed(provider.id(), key, clock.instant());
            return "processed";
        } catch (RuntimeException e) {
            events.markFailed(provider.id(), key, e.getClass().getSimpleName(), clock.instant());
            throw e;
        }
    }
}
