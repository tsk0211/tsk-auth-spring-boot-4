package dev.tsk.auth.mailer.unsubscribe;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.core.port.UserStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;

/**
 * Applies an unsubscribe: the user's email threshold becomes {@link EventSeverity#CRITICAL}, the lowest they can
 * go. Critical alerts cannot be switched off by anyone, so this never means "no email at all", and the wording
 * the caller shows must say "critical security alerts only".
 */
public class UnsubscribeService {

    private static final Logger log = LoggerFactory.getLogger(UnsubscribeService.class);

    private final UnsubscribeTokens tokens;
    private final NotificationPreferenceStore preferences;
    private final UserStore userStore;
    private final Clock clock;

    public UnsubscribeService(UnsubscribeTokens tokens, NotificationPreferenceStore preferences, UserStore userStore, Clock clock) {
        this.tokens = tokens;
        this.preferences = preferences;
        this.userStore = userStore;
        this.clock = clock;
    }

    /** @return true if the token was genuine and the preference was applied. */
    public boolean unsubscribe(String token) {
        String userId = tokens.verify(token).orElse(null);
        if (userId == null || userStore.findById(userId).isEmpty()) return false;
        preferences.save(new NotificationPreference(userId, EventSeverity.CRITICAL, clock.instant()));
        log.info("[tsk-auth/mailer] A user unsubscribed from non-critical emails.");
        return true;
    }
}
