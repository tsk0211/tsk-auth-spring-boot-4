package dev.tsk.auth.notifications.support;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;

import java.util.Map;

/**
 * Maps an EventType to a human-readable notification message.
 * Shared by TskNotificationEventHandler (broker path) and DbNotificationEventPublisher
 * (direct-DB path) so the two transports can never drift apart on what gets a notification
 * or what it says.
 *
 * Returns null for event types that should not generate a stored notification.
 */
public final class NotificationMessageBuilder {

    private NotificationMessageBuilder() {}

    public static String buildMessage(EventType type, Map<String, String> metadata) {
        return switch (type) {
            // ── User lifecycle ──────────────────────────────────────────────────
            case USER_CREATED      -> "Welcome! Your account has been created.";
            case USER_SUSPENDED    -> "Your account has been suspended. Please contact support.";
            case USER_RESTORED     -> "Your account has been restored.";
            case USER_DEACTIVATED  -> "Your account has been deactivated.";
            case USER_DELETED      -> null; // user deleted — no point storing their notification

            // ── Authentication ──────────────────────────────────────────────────
            case LOGIN_SUCCESS     -> {
                String device = metadata != null ? metadata.get("deviceInfo") : null;
                String ip     = metadata != null ? metadata.get("ipAddress") : null;
                if (device != null && ip != null) {
                    yield "New sign-in from " + device + " at IP " + ip + ".";
                } else if (device != null) {
                    yield "New sign-in detected from " + device + ".";
                } else if (ip != null) {
                    yield "New sign-in detected from IP " + ip + ".";
                } else {
                    yield "A new sign-in to your account was detected.";
                }
            }
            case NEW_DEVICE_LOGIN  -> {
                String device   = metadata != null ? metadata.get("device") : null;
                String location = metadata != null ? metadata.get("location") : null;
                String text = "New sign-in to your account from " + (device != null ? device : "a new device")
                        + (location != null ? " near " + location : "") + ".";
                yield text + " If this wasn't you, change your password and sign out your other devices.";
            }
            case LOGIN_FAILURE     -> null;
            case ACCOUNT_LOCKED    -> "Your account has been temporarily locked due to too many failed login attempts.";
            case PASSWORD_CHANGED  -> "Your password was changed. If this wasn't you, contact support immediately.";
            case PASSWORD_RESET_COMPLETE -> "Your password has been reset successfully.";
            case REFRESH_TOKEN_REUSE_DETECTED -> "A sign-in token for your account was used twice, which can mean it was stolen. "
                    + "We signed that session out. If this wasn't you, change your password now.";

            // ── MFA ─────────────────────────────────────────────────────────────
            case MFA_ENROLLED      -> "Two-factor authentication (TOTP) has been enabled on your account.";
            case MFA_REMOVED       -> "Two-factor authentication has been removed from your account.";

            // ── Session ─────────────────────────────────────────────────────────
            case SESSION_REVOKED   -> {
                String device = metadata != null ? metadata.get("deviceInfo") : null;
                yield device != null
                        ? "A session on " + device + " was signed out."
                        : "A session was signed out from your account.";
            }

            // ── API Keys ────────────────────────────────────────────────────────
            case API_KEY_CREATED   -> "A new API key was created for your account.";
            case API_KEY_REVOKED   -> "An API key was revoked.";
            case API_KEY_RATE_ANOMALY -> {
                String calls = metadata != null ? metadata.get("callsPerMinute") : null;
                yield "Unusual activity: one of your API keys made " + (calls != null ? calls : "a very large number of")
                        + " calls in a minute. If this wasn't you, revoke the key.";
            }
            case OAUTH_CLIENT_CREATED     -> "An OAuth client was registered.";
            case OAUTH_CLIENT_DEACTIVATED -> "An OAuth client was deactivated.";

            // ── Credentials & profile ───────────────────────────────────────────
            case PASSWORD_SET             -> "A password was set on your account.";
            case PASSWORD_RESET_REQUESTED -> "A password reset was requested for your account. If this wasn't you, "
                    + "ignore it — your password has not changed.";
            case PIN_SET                  -> "A PIN was set on your account.";
            case PIN_CHANGED              -> "Your PIN was changed.";
            case BACKUP_CODES_REGENERATED -> "Your recovery codes were regenerated. The previous codes no longer work.";
            case OTHER_SESSIONS_REVOKED   -> "You signed out of your other devices.";
            case PROFILE_CHANGED          -> "Your profile was updated.";
            case EMAIL_VERIFIED           -> "Your email address was verified.";
            case EMAIL_CHANGED            -> "The email address on your account was changed. If this wasn't you, contact support immediately.";
            case POLICY_PUBLISHED         -> "An authorization policy was published.";
            case POLICY_DISABLED          -> "An authorization policy was disabled.";
            case SUBSCRIPTION_LIMIT_REACHED -> "You have reached a usage limit on your plan.";

            // ── Subscription ────────────────────────────────────────────────────
            case SUBSCRIPTION_STARTED   -> "Your subscription has started. Welcome!";
            case SUBSCRIPTION_RENEWED   -> "Your subscription has been renewed.";
            case SUBSCRIPTION_EXPIRED   -> "Your subscription has expired. Renew to continue.";
            case SUBSCRIPTION_CANCELLED -> "Your subscription has been cancelled.";
            case SUBSCRIPTION_PAYMENT_FAILED -> "Your subscription renewal didn't go through. Please pay again to keep your plan.";
            case SUBSCRIPTION_REMOVED -> "Your subscription was removed because the renewal payment failed. "
                    + "Check your payment method to subscribe again.";
            case SUBSCRIPTION_PLAN_CHANGED -> {
                String plan = metadata == null ? null : metadata.get("plan");
                String change = metadata == null ? null : metadata.get("change");
                yield "Subscription plan " + (plan == null ? "" : plan + " ") + "was changed"
                        + (change == null ? "." : " (" + change + ").");
            }

            // ── Roles ───────────────────────────────────────────────────────────
            case ROLE_ASSIGNED     -> "A role was assigned to your account.";
            case ROLE_REMOVED      -> "A role was removed from your account.";

            // Anything else — no notification by default
            default -> null;
        };
    }
}
