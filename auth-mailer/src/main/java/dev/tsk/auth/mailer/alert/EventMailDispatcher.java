package dev.tsk.auth.mailer.alert;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.AuthMailService;
import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Decides which {@link AuthEvent}s become an email and sends them. The rules live in core and are only applied here:
 * <ul>
 *   <li>the severity comes from {@link EventSeverityPolicy}; ZERO is never emailed;</li>
 *   <li>{@link EmailAlertPolicy} decides per user: CRITICAL always, otherwise at or above the user's own threshold
 *       (or the global default);</li>
 *   <li><b>async</b>: the lookup and the send happen on the email queue, so the publisher call returns at once;</li>
 *   <li><b>deduplicated per user and kind</b> (account-locked at most hourly, the rest every ten minutes), so an
 *       attacker who triggers events on purpose cannot turn this into a mail-bomb against the owner;</li>
 *   <li><b>verified addresses only</b> while email verification is active, otherwise anyone could register a
 *       stranger's address and use alerts to send that stranger mail.</li>
 * </ul>
 *
 * The "your account is ready" mail (USER_CREATED, rated MEDIUM) is sent after the address is verified: when
 * verification is active it is triggered by the first EMAIL_VERIFIED event, not by sign-up. A re-verification after
 * an email change (purpose EMAIL_CHANGE) sends nothing here.
 */
public class EventMailDispatcher {

    private static final Logger log = LoggerFactory.getLogger(EventMailDispatcher.class);
    private static final int MAX_TRACKED = 10_000;

    /** Never emailed by this dispatcher, whatever their rating. */
    private static final Set<EventType> EXCLUDED = EnumSet.of(EventType.VERIFICATION_SUCCESS, EventType.VERIFICATION_FAILED,
            EventType.EMAIL_TEMPLATE_UPDATED);

    private final UserStore userStore;
    private final EmailAlertPolicy alertPolicy;
    private final EventSeverityPolicy severities;
    private final AuthMailService mail;
    private final EmailAsyncExecutor executor;
    private final boolean verificationActive;
    private final Clock clock;
    private final Map<String, Instant> lastSent = new ConcurrentHashMap<>();

    public EventMailDispatcher(UserStore userStore, EmailAlertPolicy alertPolicy, EventSeverityPolicy severities,
                               AuthMailService mail, EmailAsyncExecutor executor, boolean verificationActive, Clock clock) {
        this.userStore = userStore;
        this.alertPolicy = alertPolicy;
        this.severities = severities;
        this.mail = mail;
        this.executor = executor;
        this.verificationActive = verificationActive;
        this.clock = clock;
    }

    /** Cheap and non-blocking; never throws. */
    public void handle(AuthEvent event) {
        try {
            if (event == null || event.type() == null || event.userId() == null) return;
            EventType effective = effectiveType(event);
            if (effective == null) return;
            EventSeverity severity = severities.severityOf(effective);
            if (severity == EventSeverity.ZERO) return;
            if (recentlySent(event.userId(), effective)) return;

            executor.submit("event mail " + effective, () -> deliver(event, effective, severity));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/mailer] Event-mail handling failed: {}", e.getClass().getSimpleName());
        }
    }

    /** The event whose template and rating apply, or null if this event sends nothing. */
    private EventType effectiveType(AuthEvent event) {
        EventType type = event.type();
        if (EXCLUDED.contains(type)) return null;
        if (type == EventType.EMAIL_VERIFIED) {
            String purpose = event.metadata() == null ? null : event.metadata().get("purpose");
            return EmailVerificationToken.PURPOSE_EMAIL_CHANGE.equals(purpose) ? null : EventType.USER_CREATED;
        }
        // With verification active the welcome normally waits for EMAIL_VERIFIED; deliver() lets it through at once for a
        // user who is already verified (a social sign-up, where the identity provider vouched for the address).
        return type;
    }

    private void deliver(AuthEvent event, EventType type, EventSeverity severity) {
        String userId = event.userId();
        if (!alertPolicy.shouldEmail(userId, severity)) return;

        BaseUser user = userStore.findById(userId).orElse(null);
        if (user == null || user.getEmail() == null || user.getEmail().isBlank()) return;
        if (verificationActive && !user.isEmailVerified()) return;   // also holds the welcome back until verified
        String email = EmailAddresses.normalize(user.getEmail());
        if (!EmailAddresses.isValid(email)) return;
        // Last, so an event that sends nothing (an unverified address) does not use up the slot of the mail that follows it.
        if (!tryAcquire(userId, type)) return;

        mail.sendEvent(new AuthMailService.EventMail(email, userId, user.getName(), email, type, severity,
                event.timestamp(), event.ipAddress(), event.deviceInfo(), event.metadata()));
    }

    private boolean recentlySent(String userId, EventType type) {
        Instant previous = lastSent.get(userId + ":" + type);
        return previous != null && clock.instant().isBefore(previous.plus(cooldown(type)));
    }

    private boolean tryAcquire(String userId, EventType type) {
        Instant now = clock.instant();
        if (lastSent.size() > MAX_TRACKED) lastSent.values().removeIf(t -> t.plus(Duration.ofHours(1)).isBefore(now));
        boolean[] allowed = {false};
        lastSent.compute(userId + ":" + type, (k, previous) -> {
            if (previous == null || !now.isBefore(previous.plus(cooldown(type)))) {
                allowed[0] = true;
                return now;
            }
            return previous;
        });
        return allowed[0];
    }

    private static Duration cooldown(EventType type) {
        return type == EventType.ACCOUNT_LOCKED ? Duration.ofHours(1) : Duration.ofMinutes(10);
    }
}
