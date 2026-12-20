package dev.tsk.auth.core.port;

import java.time.Instant;
import java.util.Map;

/**
 * Port for publishing auth lifecycle events.
 * Default: no-op. Kafka (auth-kafka-producer) is the default broker; Redis Streams, Redis Pub/Sub (auth-redis-events)
 * and RabbitMQ (auth-rabbitmq-events) plug in behind the same interface, or register your own bean.
 */
public interface AuthEventPublisher {

    void publish(AuthEvent event);

    record AuthEvent(
            EventType type,
            String userId,
            String provider,
            String ipAddress,
            String deviceInfo,
            boolean success,
            Instant timestamp,
            Map<String, String> metadata,
            dev.tsk.auth.core.audit.AuditDetail detail
    ) {
        /** An event with no audit detail: the audit trail works the actor and subject out from the event and the request. */
        public AuthEvent(EventType type, String userId, String provider, String ipAddress, String deviceInfo,
                         boolean success, Instant timestamp, Map<String, String> metadata) {
            this(type, userId, provider, ipAddress, deviceInfo, success, timestamp, metadata, null);
        }

        /** The same event with who-did-what-to-which-thing attached (for the audit trail; other consumers ignore it). */
        public AuthEvent withDetail(dev.tsk.auth.core.audit.AuditDetail audit) {
            return new AuthEvent(type, userId, provider, ipAddress, deviceInfo, success, timestamp, metadata, audit);
        }

        public static AuthEvent of(EventType type, String userId, String provider,
                                   String ip, String device, boolean success) {
            return new AuthEvent(type, userId, provider, ip, device, success,
                    Instant.now(), Map.of());
        }

        public static AuthEvent of(EventType type, String userId, String provider,
                                   String ip, String device, boolean success,
                                   Map<String, String> metadata) {
            return new AuthEvent(type, userId, provider, ip, device, success,
                    Instant.now(), metadata != null ? metadata : Map.of());
        }
    }

    enum EventType {
        // ── Authentication ─────────────────────────────────────────────────────
        LOGIN_SUCCESS,
        LOGIN_FAILURE,
        /**
         * @deprecated Never published; kept so existing consumers still compile; will be removed in a future release.
         */
        @Deprecated
        LOGIN_FAILED_RATELIMITED,    // locked out by AttemptTracker (uses ACCOUNT_LOCKED instead)
        LOGOUT,
        TOKEN_REFRESH,

        // ── MFA ────────────────────────────────────────────────────────────────
        MFA_CHALLENGE_ISSUED,
        MFA_SUCCESS,
        MFA_FAILURE,
        MFA_ENROLLED,
        MFA_REMOVED,
        /** The recovery (backup) codes were replaced; the previous set no longer works. */
        BACKUP_CODES_REGENERATED,

        // ── Account ────────────────────────────────────────────────────────────
        /**
         * @deprecated Sign-up is not a separate event: a new account raises {@link #USER_CREATED}. Never published;
         * kept so existing consumers still compile.
         */
        @Deprecated
        SIGNUP,
        EMAIL_VERIFIED,
        VERIFICATION_SUCCESS,
        VERIFICATION_FAILED,
        PASSWORD_CHANGED,
        PASSWORD_RESET_COMPLETE,
        /** A password-reset link was requested for an existing account (the reset itself is PASSWORD_RESET_COMPLETE). */
        PASSWORD_RESET_REQUESTED,
        /** A password was set for the first time on an account that had none (e.g. one created by social login). */
        PASSWORD_SET,
        PIN_SET,
        PIN_CHANGED,
        PROFILE_CHANGED,
        ACCOUNT_LOCKED,
        /** A locked account was unlocked with the code emailed to its owner. */
        ACCOUNT_UNLOCKED,

        // ── Session ────────────────────────────────────────────────────────────
        SESSION_REVOKED,                    // individual session revoked
        /** "Log out of my other devices" — every session except the caller's was revoked. */
        NEW_DEVICE_LOGIN,
        OTHER_SESSIONS_REVOKED,
        /**
         * A refresh token was presented after a newer one had already been issued for the same
         * session (RefreshTokenReuseDetector rejected it) — the standard signal that a refresh
         * token was stolen and is now held by both the attacker and the legitimate user. The
         * whole session is revoked in response; this event is the audit/alerting hook for it.
         */
        REFRESH_TOKEN_REUSE_DETECTED,

        // ── API keys ───────────────────────────────────────────────────────────
        API_KEY_CREATED,
        API_KEY_REVOKED,
        /** An API key authenticated a request. High volume by nature — treat as a zero-severity event. */
        API_KEY_USED,
        /**
         * One API key made unusually many calls in a minute (default threshold 1000, see
         * tsk.auth.providers.m2m.rate-alert-threshold) — "is this you, or has the key leaked?".
         */
        API_KEY_RATE_ANOMALY,
        OAUTH_CLIENT_CREATED,
        OAUTH_CLIENT_DEACTIVATED,

        // ── Signing keys ───────────────────────────────────────────────────────
        /**
         * A signing key was rotated: the previous ACTIVE key for that type was marked RETIRING and
         * a new ACTIVE key generated. Deployment-wide and security-critical — every token issued
         * from this point is signed with a different key — so it is both audited here and pushed as
         * a notification to everyone holding the permission that authorizes it.
         */
        SIGNING_KEY_ROTATED,

        // ── User lifecycle (emitted by consuming app or admin actions) ─────────
        USER_CREATED,
        USER_DELETED,
        USER_DEACTIVATED,
        USER_SUSPENDED,
        USER_RESTORED,

        // ── Refusals, sensitive reads and rate limits (audit) ──────────────────
        /** An administrative action was refused (for example deleting a user of equal or higher access); metadata says which and why. */
        ADMIN_ACTION_DENIED,
        /** A request was refused by the authorization engine ({@code @Authorize}); metadata carries the permission and request id. */
        ACCESS_DENIED,
        /** The unused backup codes were read (they get past the second factor). */
        BACKUP_CODES_VIEWED,
        /** A step-up or confirmation check failed (wrong second-factor code or account password). */
        STEP_UP_FAILED,
        /** An external identity (social sign-in) was attached to an existing account. */
        IDENTITY_LINKED,
        /** An administrator listed or searched users (personal data was read). */
        USERS_VIEWED,
        /** An administrator read the audit trail. */
        AUDIT_VIEWED,
        /** An administrator exported part of the audit trail (metadata: the filters used and how many rows). */
        AUDIT_EXPORTED,
        /**
         * The retention job moved a month out of the audit table: archived to a file (metadata: month, rows, location, hashes) or,
         * with no backup configured, deleted. A failed attempt is published with success=false and the reason.
         */
        AUDIT_ARCHIVED,
        /** A request was refused because a rate limit was reached (sign-up, second-factor messages). */
        RATE_LIMITED,

        // ── Roles & Permissions ────────────────────────────────────────────────
        ROLE_DEFINED,          // a new role name + permission bundle was created
        ROLE_ASSIGNED,
        ROLE_REMOVED,
        /** An authorization policy version was published (made live) or disabled. */
        POLICY_PUBLISHED,
        POLICY_DISABLED,
        /**
         * @deprecated Never published; kept so existing consumers still compile; will be removed in a future release.
         */
        @Deprecated
        PERMISSION_ELEVATED,      // a direct permission grant was added
        /**
         * @deprecated Never published; kept so existing consumers still compile; will be removed in a future release.
         */
        @Deprecated
        PERMISSION_REVOKED,       // a direct permission grant was removed (back to role baseline)
        /**
         * @deprecated Never published; kept so existing consumers still compile; will be removed in a future release.
         */
        @Deprecated
        PERMISSION_DENIED,        // a role-default permission was explicitly withheld for one user
        /**
         * @deprecated Never published; kept so existing consumers still compile; will be removed in a future release.
         */
        @Deprecated
        PERMISSION_RESTORED,      // a prior denial was lifted (role-default permission restored)

        // ── Subscription ───────────────────────────────────────────────────────
        SUBSCRIPTION_STARTED,
        SUBSCRIPTION_COMPLETED,
        SUBSCRIPTION_RENEWED,
        SUBSCRIPTION_EXPIRED,
        SUBSCRIPTION_CANCELLED,
        /**
         * A usage quota of the user's plan was reached. auth-subscription's QuotaService publishes it once per quota
         * and period (metadata: quota, limit); other metering code may publish it too.
         */
        SUBSCRIPTION_LIMIT_REACHED,
        /**
         * A renewal did not go through and the user is asked to pay again (metadata: plan, and payUrl when configured).
         * Rated CRITICAL, so it is always emailed.
         */
        SUBSCRIPTION_PAYMENT_FAILED,
        /**
         * The user's paid subscription was removed after the renewal still failed, and they are back on the free plan
         * (metadata: plan, reason). Rated CRITICAL, so it is always emailed.
         */
        SUBSCRIPTION_REMOVED,
        /**
         * An admin created, edited (new version) or changed the status of a subscription plan. Published once to every
         * user whose role grants the plan-write permission (metadata: plan, change, actor).
         */
        SUBSCRIPTION_PLAN_CHANGED,

        // ── Email ──────────────────────────────────────────────────────────────
        /**
         * The user changed the email address of their account. The new address starts unverified, every
         * session and live access token of the user was ended, and the old address is told by email.
         * Metadata carries the masked new address, never the addresses themselves.
         */
        EMAIL_CHANGED,
        /** An email template draft was saved (OWNER only). Metadata: template key and version. */
        EMAIL_TEMPLATE_UPDATED,
        /** An email template version was published, rolled back to, or reverted to the built-in default (OWNER only). */
        EMAIL_TEMPLATE_PUBLISHED
    }
}
