package dev.tsk.payments.store;

import dev.tsk.payments.port.WebhookEventStore;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Seen webhook events in memory, for tests and demos only. */
public class InMemoryWebhookEventStore implements WebhookEventStore {

    private record Entry(String state, Instant at) { }

    private final Map<String, Entry> events = new ConcurrentHashMap<>();

    @Override
    public boolean claim(String provider, String eventId, Instant now, Duration staleAfter) {
        boolean[] claimed = {false};
        events.compute(provider + ":" + eventId, (k, e) -> {
            if (e == null || "FAILED".equals(e.state()) || ("PROCESSING".equals(e.state()) && e.at().plus(staleAfter).isBefore(now))) {
                claimed[0] = true;
                return new Entry("PROCESSING", now);
            }
            return e;
        });
        return claimed[0];
    }

    @Override
    public void markProcessed(String provider, String eventId, Instant now) {
        events.put(provider + ":" + eventId, new Entry("PROCESSED", now));
    }

    @Override
    public void markFailed(String provider, String eventId, String error, Instant now) {
        events.put(provider + ":" + eventId, new Entry("FAILED", now));
    }
}
