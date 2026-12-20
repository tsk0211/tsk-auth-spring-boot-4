package dev.tsk.auth.mailer.template;

import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.email.template.EmailTemplate;
import dev.tsk.email.template.TemplateSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Serves the PUBLISHED version of a template from the {@link EmailTemplateStore}, ahead of the external folder and
 * the built-in defaults. Cached for a few seconds so a send does not cost a query, and invalidated on publish so
 * the editing instance sees its change at once (other instances catch up within the TTL).
 *
 * A store outage or an unreadable row never blocks mail: the lookup falls through to the built-in template.
 */
public class StoreTemplateSource implements TemplateSource {

    private static final Logger log = LoggerFactory.getLogger(StoreTemplateSource.class);
    static final long TTL_MILLIS = 15_000;

    private record Entry(Optional<EmailTemplate> value, long loadedAt) {}

    private final EmailTemplateStore store;
    private final Clock clock;
    private final ConcurrentHashMap<String, Entry> cache = new ConcurrentHashMap<>();

    public StoreTemplateSource(EmailTemplateStore store, Clock clock) {
        this.store = store;
        this.clock = clock;
    }

    @Override
    public Optional<EmailTemplate> find(String key) {
        if (!EmailTemplate.isValidKey(key)) return Optional.empty();
        long now = clock.millis();
        Entry cached = cache.get(key);
        if (cached != null && now - cached.loadedAt() < TTL_MILLIS) return cached.value();
        try {
            Optional<EmailTemplate> loaded = store.findPublished(key).map(StoreTemplateSource::toTemplate);
            cache.put(key, new Entry(loaded, now));
            return loaded;
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/mailer] Could not read template '{}' from the store ({}); using the built-in one.", key, e.getClass().getSimpleName());
            return cached != null ? cached.value() : Optional.empty();
        }
    }

    public void invalidate(String key) {
        cache.remove(key);
    }

    private static EmailTemplate toTemplate(EmailTemplateRecord r) {
        try {
            return new EmailTemplate(r.getKey(), r.getSubject(), r.getHtml(), r.getText());
        } catch (IllegalArgumentException e) {
            log.warn("[tsk-auth/mailer] The published template '{}' is unreadable; using the built-in one.", r.getKey());
            return null;
        }
    }
}
