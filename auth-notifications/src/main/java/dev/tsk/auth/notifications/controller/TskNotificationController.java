package dev.tsk.auth.notifications.controller;

import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Default {@link NotificationApi}: serves stored auth-event notifications to authenticated users. Authentication is
 * required for every route (enforced by a null-principal guard); principal.getName() is the userId from the JWT
 * subject claim.
 */
@RestController
public class TskNotificationController implements NotificationApi {

    /** Shown with the preferences so a UI can display it next to the control. Also documented in the guide. */
    public static final String CRITICAL_NOTICE =
            "Critical security alerts are always emailed. They cannot be switched off, whatever level you choose.";

    private final NotificationPort notificationPort;
    private final NotificationPreferenceStore preferenceStore;   // null = preferences not available
    private final EmailAlertPolicy emailPolicy;                  // null = preferences not available

    public TskNotificationController(NotificationPort notificationPort) {
        this(notificationPort, null, null);
    }

    public TskNotificationController(NotificationPort notificationPort,
                                         NotificationPreferenceStore preferenceStore,
                                         EmailAlertPolicy emailPolicy) {
        this.notificationPort = notificationPort;
        this.preferenceStore = preferenceStore;
        this.emailPolicy = emailPolicy;
    }

    // ── Preferences ───────────────────────────────────────────────────────────────

    /** The authenticated user's notification settings (the user is the bearer token's subject). */
    @Override
    public ResponseEntity<?> getPreferences(Principal principal) {
        if (principal == null) return unauthorized("Authentication required");
        if (preferenceStore == null || emailPolicy == null) return preferencesUnavailable();
        return ResponseEntity.ok(preferencesView(principal.getName()));
    }

    /**
     * PUT /notifications/preferences  {"emailMinSeverity": "LOW" | "MEDIUM" | "CRITICAL"}
     *
     * "Email me at this level or above." There is deliberately no way to turn critical alerts off: CRITICAL
     * is emailed whatever is chosen here, and "CRITICAL" simply means "nothing below critical".
     */
    @Override
    public ResponseEntity<?> updatePreferences(UpdatePreferencesRequest req, Principal principal) {
        if (principal == null) return unauthorized("Authentication required");
        if (preferenceStore == null || emailPolicy == null) return preferencesUnavailable();
        preferenceStore.save(new NotificationPreference(principal.getName(),
                EventSeverity.valueOf(req.getEmailMinSeverity().trim().toUpperCase(java.util.Locale.ROOT)), Instant.now()));
        return ResponseEntity.ok(preferencesView(principal.getName()));
    }

    /** DELETE /notifications/preferences — go back to the server default. */
    @Override
    public ResponseEntity<?> resetPreferences(Principal principal) {
        if (principal == null) return unauthorized("Authentication required");
        if (preferenceStore == null || emailPolicy == null) return preferencesUnavailable();
        preferenceStore.deleteByUserId(principal.getName());
        return ResponseEntity.ok(preferencesView(principal.getName()));
    }

    private Map<String, Object> preferencesView(String userId) {
        boolean custom = preferenceStore.findByUserId(userId)
                .map(p -> p.getEmailMinSeverity() != null && p.getEmailMinSeverity().isSelectableThreshold())
                .orElse(false);
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("emailMinSeverity", emailPolicy.thresholdFor(userId).name());
        view.put("usingDefault", !custom);
        view.put("defaultEmailMinSeverity", emailPolicy.defaultThreshold().name());
        view.put("options", List.of("LOW", "MEDIUM", "CRITICAL"));
        view.put("criticalAlwaysEmailed", true);
        view.put("notice", CRITICAL_NOTICE);
        return view;
    }

    private ResponseEntity<?> preferencesUnavailable() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("success", false, "message", "Notification preferences are not available on this server."));
    }

    // ── Notifications ─────────────────────────────────────────────────────────────

    /**
     * GET /notifications?limit=20&offset=0&read=false   or   GET /notifications?scope=platform
     *
     * Your notifications, newest first ({@code read}: null = all, true = only read, false = only unread); or, with
     * {@code scope=platform}, platform-level notifications (userId IS NULL: system announcements, maintenance
     * windows), which every authenticated user may see.
     */
    @Override
    public ResponseEntity<?> list(Principal principal, int limit, int offset, Boolean read, String scope) {
        if (principal == null) return unauthorized("Authentication required");

        int safeLimit  = clamp(limit);
        int safeOffset = Math.max(offset, 0);

        if (scope != null) {
            if (!"platform".equalsIgnoreCase(scope)) {
                return ResponseEntity.badRequest().body(Map.of("success", false, "message", "scope must be platform"));
            }
            List<AuthNotification> platform = notificationPort.getPlatformNotifications(safeLimit, safeOffset);
            return ResponseEntity.ok(Map.of(
                    "notifications", platform,
                    "limit",         safeLimit,
                    "offset",        safeOffset
            ));
        }

        List<AuthNotification> notifications =
                notificationPort.getUserNotifications(principal.getName(), read, safeLimit, safeOffset);
        long unreadCount = notificationPort.countUnread(principal.getName());

        return ResponseEntity.ok(Map.of(
                "notifications", notifications,
                "unreadCount",   unreadCount,
                "limit",         safeLimit,
                "offset",        safeOffset
        ));
    }

    /**
     * PATCH /notifications/{id}  {"read": true}
     *
     * Marks a single notification as read. Returns 404 if the notification doesn't exist or doesn't belong to the caller.
     */
    @Override
    public ResponseEntity<?> markRead(String notificationId, MarkReadRequest body, Principal principal) {
        if (principal == null) return unauthorized("Authentication required");
        if (!Boolean.TRUE.equals(body.getRead())) return onlyReadTrue();
        boolean updated = notificationPort.markAsRead(notificationId, principal.getName());
        if (!updated) return ResponseEntity.notFound().build();
        return ResponseEntity.ok(Map.of("message", "Notification marked as read"));
    }

    /**
     * PATCH /notifications?state=unread  {"read": true}
     *
     * Marks every unread notification of the authenticated user as read.
     */
    @Override
    public ResponseEntity<?> markAllRead(String state, MarkReadRequest body, Principal principal) {
        if (principal == null) return unauthorized("Authentication required");
        if (!"unread".equalsIgnoreCase(state)) {
            return ResponseEntity.badRequest().body(Map.of("success", false, "message", "state must be unread"));
        }
        if (!Boolean.TRUE.equals(body.getRead())) return onlyReadTrue();
        int count = notificationPort.markAllAsRead(principal.getName());
        return ResponseEntity.ok(Map.of(
                "message", "All notifications marked as read",
                "count",   count
        ));
    }

    // ─────────────────────────────────────────────────────────────────────────────

    private static ResponseEntity<?> onlyReadTrue() {
        return ResponseEntity.unprocessableEntity()
                .body(Map.of("success", false, "message", "Only {\"read\": true} is supported"));
    }

    private ResponseEntity<?> unauthorized(String msg) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("success", false, "message", msg));
    }

    /** Clamps the requested page size to [1, 100]. */
    private int clamp(int limit) {
        return Math.min(Math.max(limit, 1), 100);
    }
}
