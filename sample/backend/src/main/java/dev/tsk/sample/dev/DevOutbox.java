package dev.tsk.sample.dev;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.UUID;

/**
 * Keeps the last messages the application "sent", so a developer can see the codes and links without a real SMS
 * provider or mail server.
 *
 * <p><b>Sample only.</b> It exposes one-time codes and reset links over HTTP. It is switched on by
 * {@code sample.dev-outbox.enabled=true} and must never be enabled in a real deployment.
 */
@Component
@ConditionalOnProperty(name = "sample.dev-outbox.enabled", havingValue = "true")
public class DevOutbox {

    private static final int MAX = 50;

    private final LinkedList<Entry> entries = new LinkedList<>();

    public synchronized void add(String kind, String to, String subject, String text) {
        entries.addFirst(new Entry(UUID.randomUUID().toString(), kind, to, subject, text, Instant.now()));
        while (entries.size() > MAX) {
            entries.removeLast();
        }
    }

    public synchronized List<Entry> list() {
        return Collections.unmodifiableList(new ArrayList<>(entries));
    }

    public synchronized void clear() {
        entries.clear();
    }

    public record Entry(String id, String kind, String to, String subject, String text, Instant at) { }
}
