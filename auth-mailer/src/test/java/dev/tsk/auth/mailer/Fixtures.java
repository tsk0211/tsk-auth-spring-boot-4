package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.model.EmailTemplateRecord.Status;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.template.Branding;
import dev.tsk.email.template.ChainedTemplateSource;
import dev.tsk.email.template.ClasspathTemplateSource;
import dev.tsk.email.template.TskEmailLayout;
import dev.tsk.email.template.EmailLayout;
import dev.tsk.email.template.EmailRenderer;
import dev.tsk.email.template.TemplateSchemaRegistry;
import dev.tsk.email.template.TemplateSource;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Shared test doubles. Nothing here touches a network. */
final class Fixtures {

    static final Branding BRANDING = new Branding("My App", "#2563eb", "https://app.test/help");
    static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes();

    private Fixtures() {}

    static class RecordingSender implements EmailSender {
        final List<EmailMessage> sent = new CopyOnWriteArrayList<>();
        volatile boolean fail;

        @Override
        public void send(EmailMessage message) {
            if (fail) throw new dev.tsk.email.sender.EmailDeliveryException("fake", "boom");
            sent.add(message);
        }

        @Override
        public String name() {
            return "fake";
        }

        EmailMessage last() {
            return sent.get(sent.size() - 1);
        }
    }

    static class MutableClock extends Clock {
        private volatile Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    static class MemoryPreferenceStore implements NotificationPreferenceStore {
        final Map<String, NotificationPreference> map = new ConcurrentHashMap<>();
        @Override public Optional<NotificationPreference> findByUserId(String userId) { return Optional.ofNullable(map.get(userId)); }
        @Override public NotificationPreference save(NotificationPreference p) { map.put(p.getUserId(), p); return p; }
        @Override public void deleteByUserId(String userId) { map.remove(userId); }
    }

    static class MemoryAttemptTracker implements AttemptTracker {
        final Map<String, Integer> failures = new ConcurrentHashMap<>();
        final int limit;
        MemoryAttemptTracker(int limit) { this.limit = limit; }
        @Override public boolean isLocked(String key) { return failures.getOrDefault(key, 0) >= limit; }
        @Override public void recordFailure(String key) { failures.merge(key, 1, Integer::sum); }
        @Override public void recordSuccess(String key) { failures.remove(key); }
    }

    static class MemoryVerificationStore implements EmailVerificationStore {
        final Map<String, EmailVerificationToken> tokens = new ConcurrentHashMap<>();
        @Override public EmailVerificationToken save(EmailVerificationToken t) { tokens.put(t.getId(), t); return t; }
        @Override public Optional<EmailVerificationToken> findByTokenHash(String hash) {
            return tokens.values().stream().filter(t -> hash.equals(t.getTokenHash())).findFirst();
        }
        @Override public Optional<EmailVerificationToken> findActiveByUserId(String userId) {
            return tokens.values().stream().filter(t -> userId.equals(t.getUserId()) && !t.isConsumed())
                    .max(Comparator.comparing(EmailVerificationToken::getCreatedAt));
        }
        @Override public void invalidateForUser(String userId) {
            tokens.values().stream().filter(t -> userId.equals(t.getUserId()) && !t.isConsumed()).forEach(t -> t.setConsumedAt(Instant.now()));
        }
        @Override public synchronized int incrementAttempts(String id) {
            EmailVerificationToken t = tokens.get(id);
            t.setAttempts(t.getAttempts() + 1);
            return t.getAttempts();
        }
        @Override public synchronized boolean markUsed(String id) {
            EmailVerificationToken t = tokens.get(id);
            if (t == null || t.isConsumed()) return false;
            t.setConsumedAt(Instant.now());
            return true;
        }
        @Override public int deleteExpiredBefore(Instant cutoff) { return 0; }
    }

    static class MemoryTemplateStore implements EmailTemplateStore {
        final List<EmailTemplateRecord> rows = new ArrayList<>();

        @Override public Optional<EmailTemplateRecord> findPublished(String key) { return byStatus(key, Status.PUBLISHED); }
        @Override public Optional<EmailTemplateRecord> findDraft(String key) { return byStatus(key, Status.DRAFT); }
        @Override public Optional<EmailTemplateRecord> findVersion(String key, int version) {
            return rows.stream().filter(r -> r.getKey().equals(key) && r.getVersion() == version).findFirst();
        }
        @Override public List<EmailTemplateRecord> findAllVersions(String key) {
            return rows.stream().filter(r -> r.getKey().equals(key)).sorted(Comparator.comparingInt(EmailTemplateRecord::getVersion).reversed()).toList();
        }
        @Override public EmailTemplateRecord saveDraft(String key, String subject, String html, String text, String actor, Instant at) {
            EmailTemplateRecord r = byStatus(key, Status.DRAFT).orElseGet(() -> {
                EmailTemplateRecord n = new EmailTemplateRecord();
                n.setKey(key);
                n.setVersion(findAllVersions(key).stream().mapToInt(EmailTemplateRecord::getVersion).max().orElse(0) + 1);
                n.setStatus(Status.DRAFT);
                rows.add(n);
                return n;
            });
            r.setSubject(subject); r.setHtml(html); r.setText(text); r.setUpdatedBy(actor); r.setUpdatedAt(at);
            return r;
        }
        @Override public Optional<EmailTemplateRecord> publish(String key, int version, String actor, Instant at) {
            Optional<EmailTemplateRecord> target = findVersion(key, version);
            if (target.isEmpty()) return Optional.empty();
            byStatus(key, Status.PUBLISHED).filter(c -> c != target.get()).ifPresent(c -> c.setStatus(Status.ARCHIVED));
            target.get().setStatus(Status.PUBLISHED);
            target.get().setPublishedBy(actor);
            target.get().setPublishedAt(at);
            return target;
        }
        @Override public boolean unpublish(String key) {
            Optional<EmailTemplateRecord> p = byStatus(key, Status.PUBLISHED);
            p.ifPresent(r -> r.setStatus(Status.ARCHIVED));
            return p.isPresent();
        }
        @Override public boolean deleteDraft(String key) {
            Optional<EmailTemplateRecord> d = byStatus(key, Status.DRAFT);
            d.ifPresent(rows::remove);
            return d.isPresent();
        }
        private Optional<EmailTemplateRecord> byStatus(String key, Status s) {
            return rows.stream().filter(r -> r.getKey().equals(key) && r.getStatus() == s).findFirst();
        }
    }

    static BaseUser user(String id, String email, String name, boolean verified) {
        BaseUser u = new BaseUser();
        u.setId(id);
        u.setEmail(email);
        u.setName(name);
        u.setEmailVerified(verified);
        return u;
    }

    /** A UserStore over the given users; save() keeps the same instances. */
    static UserStore userStore(BaseUser... users) {
        UserStore store = mock(UserStore.class);
        for (BaseUser u : users) {
            when(store.findById(u.getId())).thenReturn(Optional.of(u));
            when(store.findByEmail(u.getEmail())).thenReturn(Optional.of(u));
        }
        when(store.save(any(BaseUser.class))).thenAnswer(i -> i.getArgument(0));
        return store;
    }

    static MailerProperties props() {
        MailerProperties p = new MailerProperties();
        p.setSecureAccountUrl("https://app.test/security");
        p.setLoginUrl("https://app.test/login");
        p.getUnsubscribe().setPageUrl("https://app.test/unsubscribe");
        p.getUnsubscribe().setOneClickUrl("https://api.test/v1/auth/notifications/optouts");
        return p;
    }

    static EmailVerificationProperties verificationProps() {
        EmailVerificationProperties p = new EmailVerificationProperties();
        p.setUrlBase("https://app.test");
        return p;
    }

    static TemplateSchemaRegistry registry() {
        return new TemplateSchemaRegistry(List.of(MailTemplates.schemaProvider()));
    }

    static EmailLayout layout() {
        return new TskEmailLayout(BRANDING);
    }

    /** A renderer over the real built-in templates plus any extra (higher priority) sources. */
    static MailRenderer renderer(TemplateSource... first) {
        List<TemplateSource> chain = new ArrayList<>(List.of(first));
        chain.add(new ClasspathTemplateSource());
        EmailRenderer live = new EmailRenderer(new ChainedTemplateSource(chain), layout(), registry());
        EmailRenderer builtIn = new EmailRenderer(new ClasspathTemplateSource(), layout(), registry());
        return new MailRenderer(live, builtIn);
    }

    static AuthMailService mail(RecordingSender sender, MailerProperties props, Clock clock) {
        UnsubscribeTokens tokens = new UnsubscribeTokens(KEY, clock);
        return new AuthMailService(sender, renderer(), BRANDING, props, verificationProps(), tokens,
                new EventSeverityPolicy(), 15, clock);
    }

    /** Waits until everything submitted so far to a single-thread executor has run. */
    static void drain(dev.tsk.email.async.EmailAsyncExecutor executor) throws InterruptedException {
        CountDownLatch latch = new CountDownLatch(1);
        executor.submit("barrier", latch::countDown);
        if (!latch.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("executor did not drain");
    }

    static Map<String, String> meta(String... kv) {
        Map<String, String> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put(kv[i], kv[i + 1]);
        return m;
    }
}
