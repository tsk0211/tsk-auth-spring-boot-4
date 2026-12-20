package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.email.template.TemplateContext;
import dev.tsk.email.template.TemplateSchema;
import dev.tsk.email.template.TemplateSchemaProvider;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Every message this module can send: its template key, what an editor may write in it, and sample data for
 * previews. A template key is either a fixed name (VERIFY_EMAIL, PASSWORD_RESET, MAGIC_LINK, OTP, SECURITY_EVENT)
 * or the name of an {@link EventType}; an event with no template of its own falls back to SECURITY_EVENT.
 */
public final class MailTemplates {

    public static final String VERIFY_EMAIL = "VERIFY_EMAIL";
    public static final String PASSWORD_RESET = "PASSWORD_RESET";
    public static final String MAGIC_LINK = "MAGIC_LINK";
    public static final String OTP = "OTP";
    /** Tells an invited person the code they will need, together with the link their administrator hands over. */
    public static final String INVITATION = "INVITATION";
    /** The fallback for any rated event without a dedicated template. */
    public static final String SECURITY_EVENT = "SECURITY_EVENT";

    /** Events that have a dedicated, hand-written built-in template. */
    public static final List<EventType> DEDICATED_EVENTS = List.of(
            EventType.USER_CREATED, EventType.NEW_DEVICE_LOGIN, EventType.PASSWORD_CHANGED,
            EventType.PASSWORD_RESET_COMPLETE, EventType.PASSWORD_SET, EventType.PIN_SET, EventType.PIN_CHANGED,
            EventType.MFA_ENROLLED, EventType.MFA_REMOVED, EventType.BACKUP_CODES_REGENERATED,
            EventType.ACCOUNT_LOCKED, EventType.REFRESH_TOKEN_REUSE_DETECTED, EventType.EMAIL_CHANGED);

    private MailTemplates() {}

    // ── Schemas ──────────────────────────────────────────────────────────────

    /** The schema of every message, for validation and for the editor's field list. */
    public static TemplateSchemaProvider schemaProvider() {
        return MailTemplates::allSchemas;
    }

    public static List<TemplateSchema> allSchemas() {
        List<TemplateSchema> all = new ArrayList<>();
        all.add(TemplateSchema.builder(VERIFY_EMAIL, "Asks a new or changed address to prove it is theirs. Must keep the link or the code.")
                .text("user.name", "The user's name, if known").requiredText("app.name", "Your application's name")
                .url("link", "The verification link (http/https)").text("code", "The 6-digit verification code")
                .text("linkExpiry", "How long the link works, e.g. 24 hours").text("codeExpiry", "How long the code works, e.g. 10 minutes")
                .requireAnyOf("link", "code").build());
        all.add(TemplateSchema.builder(PASSWORD_RESET, "Sent when someone asks to reset a password. Must keep the reset link.")
                .requiredText("app.name", "Your application's name").requiredUrl("link", "The password reset link (http/https)")
                .text("expiry", "How long the link works, e.g. 15 minutes").requireAnyOf("link").build());
        all.add(TemplateSchema.builder(MAGIC_LINK, "A one-click sign-in link. Must keep the link.")
                .requiredText("app.name", "Your application's name").requiredUrl("link", "The sign-in link (http/https)")
                .requireAnyOf("link").build());
        all.add(TemplateSchema.builder(OTP, "A one-time code. Must keep the code.")
                .requiredText("app.name", "Your application's name").requiredText("code", "The one-time code")
                .requireAnyOf("code").build());
        all.add(TemplateSchema.builder(INVITATION, "Sent to a person whose account the owner created: the code they need with the link the owner gives them. Must keep the code.")
                .text("user.name", "The invited person's name, if known").requiredText("app.name", "Your application's name")
                .requiredText("code", "The invitation code").text("expiry", "How long the invitation works, e.g. 3 days")
                .requireAnyOf("code").build());
        all.add(eventSchema(SECURITY_EVENT, "The fallback for any account or security event that has no message of its own."));
        for (EventType t : DEDICATED_EVENTS) {
            all.add(eventSchema(t.name(), "Sent when this happens: " + describe(t)[1]));
        }
        return all;
    }

    private static TemplateSchema eventSchema(String key, String description) {
        return TemplateSchema.builder(key, description)
                .text("user.name", "The user's name, if known").text("user.email", "The user's email address")
                .requiredText("app.name", "Your application's name")
                .text("event.title", "A short title for the event").text("event.description", "A sentence describing the event")
                .text("event.time", "When it happened (UTC)").text("event.ip", "The IP address it came from, if known")
                .text("event.device", "The device, if known").text("event.location", "Roughly where, e.g. Pune, Maharashtra, India")
                .text("event.city", "City, if known").text("event.region", "Region or state, if known")
                .text("event.country", "Country, if known").text("event.detail", "Extra detail for some events (for example the masked new email)")
                .url("secureAccountUrl", "Link to secure the account, if configured").url("loginUrl", "Link to the sign-in page, if configured")
                .build();
    }

    // ── Wording for events without a dedicated template ──────────────────────

    private static final Map<EventType, String[]> TEXTS = new EnumMap<>(EventType.class);

    static {
        TEXTS.put(EventType.USER_CREATED, new String[]{"Your account is ready", "Your account was registered and is ready to use."});
        TEXTS.put(EventType.NEW_DEVICE_LOGIN, new String[]{"New sign-in", "Your account was signed in to from a device we haven't seen before."});
        TEXTS.put(EventType.PASSWORD_CHANGED, new String[]{"Password changed", "Your password was changed."});
        TEXTS.put(EventType.PASSWORD_RESET_COMPLETE, new String[]{"Password reset", "Your password was reset."});
        TEXTS.put(EventType.PASSWORD_SET, new String[]{"Password set", "A password was added to your account."});
        TEXTS.put(EventType.PIN_SET, new String[]{"PIN set", "A PIN was set on your account."});
        TEXTS.put(EventType.PIN_CHANGED, new String[]{"PIN changed", "Your PIN was changed."});
        TEXTS.put(EventType.MFA_ENROLLED, new String[]{"Two-factor authentication on", "Two-factor authentication was turned on for your account."});
        TEXTS.put(EventType.MFA_REMOVED, new String[]{"Two-factor authentication off", "Two-factor authentication was removed from your account."});
        TEXTS.put(EventType.BACKUP_CODES_REGENERATED, new String[]{"Recovery codes replaced", "Your recovery codes were replaced; the old ones no longer work."});
        TEXTS.put(EventType.ACCOUNT_LOCKED, new String[]{"Account locked", "Your account was temporarily locked after too many failed sign-in attempts."});
        TEXTS.put(EventType.REFRESH_TOKEN_REUSE_DETECTED, new String[]{"Possible stolen sign-in", "A sign-in token for your account was used twice, which can mean it was stolen. The session was ended."});
        TEXTS.put(EventType.EMAIL_CHANGED, new String[]{"Email address changed", "The email address on your account was changed."});
        TEXTS.put(EventType.SESSION_REVOKED, new String[]{"Session ended", "One of your sessions was signed out."});
        TEXTS.put(EventType.OTHER_SESSIONS_REVOKED, new String[]{"Signed out of other devices", "You signed out of all your other devices."});
        TEXTS.put(EventType.PROFILE_CHANGED, new String[]{"Profile updated", "Your profile was updated."});
        TEXTS.put(EventType.PASSWORD_RESET_REQUESTED, new String[]{"Password reset requested", "A password reset was requested for your account."});
        TEXTS.put(EventType.EMAIL_VERIFIED, new String[]{"Email verified", "Your email address was verified."});
        TEXTS.put(EventType.USER_SUSPENDED, new String[]{"Account suspended", "Your account was suspended."});
        TEXTS.put(EventType.USER_DEACTIVATED, new String[]{"Account deactivated", "Your account was deactivated."});
        TEXTS.put(EventType.USER_RESTORED, new String[]{"Account restored", "Your account was restored."});
        TEXTS.put(EventType.USER_DELETED, new String[]{"Account deleted", "Your account was deleted."});
        TEXTS.put(EventType.ROLE_ASSIGNED, new String[]{"Role assigned", "A role was assigned to your account."});
        TEXTS.put(EventType.ROLE_REMOVED, new String[]{"Role removed", "A role was removed from your account."});
        TEXTS.put(EventType.POLICY_PUBLISHED, new String[]{"Policy published", "An authorization policy was published."});
        TEXTS.put(EventType.POLICY_DISABLED, new String[]{"Policy disabled", "An authorization policy was disabled."});
        TEXTS.put(EventType.API_KEY_CREATED, new String[]{"API key created", "A new API key was created for your account."});
        TEXTS.put(EventType.API_KEY_REVOKED, new String[]{"API key revoked", "An API key was revoked."});
        TEXTS.put(EventType.API_KEY_RATE_ANOMALY, new String[]{"Unusual API key activity", "One of your API keys made unusually many calls in a minute."});
        TEXTS.put(EventType.OAUTH_CLIENT_CREATED, new String[]{"OAuth client created", "An OAuth client was registered."});
        TEXTS.put(EventType.OAUTH_CLIENT_DEACTIVATED, new String[]{"OAuth client deactivated", "An OAuth client was deactivated."});
        TEXTS.put(EventType.SIGNING_KEY_ROTATED, new String[]{"Signing key rotated", "A signing key was rotated."});
        TEXTS.put(EventType.EMAIL_TEMPLATE_UPDATED, new String[]{"Email template edited", "An email template draft was saved."});
        TEXTS.put(EventType.EMAIL_TEMPLATE_PUBLISHED, new String[]{"Email template published", "An email template was published or reverted."});
        TEXTS.put(EventType.SUBSCRIPTION_LIMIT_REACHED, new String[]{"Usage limit reached", "You have reached a usage limit on your plan."});
        TEXTS.put(EventType.SUBSCRIPTION_PAYMENT_FAILED, new String[]{"Your subscription payment failed",
                "Your subscription renewal didn't go through. Please pay again, or update your payment method, to keep your plan."});
        TEXTS.put(EventType.SUBSCRIPTION_REMOVED, new String[]{"Your subscription was removed",
                "Your subscription was removed because the renewal payment still failed, and your account is back on the free plan. "
                        + "Check your payment method and subscribe again to get your plan back."});
        TEXTS.put(EventType.SUBSCRIPTION_PLAN_CHANGED, new String[]{"A subscription plan was changed",
                "A subscription plan was created or changed by an administrator."});
    }

    /** {title, description} for an event, never null. */
    public static String[] describe(EventType type) {
        String[] known = TEXTS.get(type);
        if (known != null) return known;
        String words = type.name().toLowerCase(Locale.ROOT).replace('_', ' ');
        String title = Character.toUpperCase(words.charAt(0)) + words.substring(1);
        return new String[]{title, "This happened on your account: " + words + "."};
    }

    // ── Sample data for previews and test sends ──────────────────────────────

    /** Realistic made-up data so an editor can see a message the way a recipient would. */
    public static Map<String, Object> sampleContext(String key, String appName) {
        TemplateContext.Builder b = TemplateContext.builder()
                .put("app", Map.of("name", appName))
                .put("user", Map.of("name", "Alex Sample", "email", "alex@example.com"))
                .put("link", "https://app.example.com/preview/link?token=sample")
                .put("code", "123456")
                .put("linkExpiry", "24 hours").put("codeExpiry", "10 minutes").put("expiry", "15 minutes")
                .put("secureAccountUrl", "https://app.example.com/security")
                .put("loginUrl", "https://app.example.com/login");
        EventType type = eventTypeOrNull(key);
        String[] text = type != null ? describe(type) : new String[]{"Account activity", "Something happened on your account."};
        b.put("event", Map.of("title", text[0], "description", text[1], "time", "2 Oct 2026, 10:15 UTC",
                "ip", "203.0.113.7", "device", "Chrome on Windows", "location", "Pune, Maharashtra, India",
                "city", "Pune", "region", "Maharashtra", "country", "India", "detail", "a***@example.com"));
        return b.build();
    }

    public static EventType eventTypeOrNull(String key) {
        try {
            return EventType.valueOf(key);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
