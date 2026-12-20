package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.support.EmailAddresses;
import dev.tsk.email.template.Branding;
import dev.tsk.email.template.LayoutExtras;
import dev.tsk.email.template.RenderedEmail;
import dev.tsk.email.template.TemplateContext;
import dev.tsk.email.template.TemplateEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * The synchronous {@link AuthEmailNotificationPort}: build the context, render the template, send. Also sends the
 * event mails the {@code EventMailDispatcher} decides on. Throws on failure ({@code EmailDeliveryException} from
 * the transport); in an application it is normally wrapped by {@link AsyncAuthEmailNotificationPort}.
 *
 * Never logs a link or code, only the masked address and the subject.
 *
 * Footers: alert mail (events) carries fixed footer content that an editor cannot remove: critical mail gets a
 * "secure your account" notice, everything else gets the preferences hint and the unsubscribe link. Transactional
 * mail (verification, password reset, magic link, one-time code) gets neither.
 */
public class AuthMailService implements AuthEmailNotificationPort {

    private static final Logger log = LoggerFactory.getLogger(AuthMailService.class);
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm 'UTC'", Locale.ENGLISH).withZone(ZoneOffset.UTC);

    /** What an event mail needs. {@code meta} is the event's metadata (device, city, region, country, location, detail). */
    public record EventMail(String to, String userId, String userName, String userEmail, EventType type,
                            EventSeverity severity, Instant at, String ip, String device, Map<String, String> meta) {}

    private final EmailSender sender;
    private final MailRenderer renderer;
    private final Branding branding;
    private final MailerProperties props;
    private final EmailVerificationProperties verification;
    private final UnsubscribeTokens unsubscribeTokens;   // null when unsubscribe is off
    private final EventSeverityPolicy severities;
    private final long passwordResetExpiryMinutes;
    private final Clock clock;

    public AuthMailService(EmailSender sender, MailRenderer renderer, Branding branding, MailerProperties props,
                           EmailVerificationProperties verification, UnsubscribeTokens unsubscribeTokens,
                           EventSeverityPolicy severities, long passwordResetExpiryMinutes, Clock clock) {
        this.sender = sender;
        this.renderer = renderer;
        this.branding = branding;
        this.props = props;
        this.verification = verification;
        this.unsubscribeTokens = unsubscribeTokens;
        this.severities = severities;
        this.passwordResetExpiryMinutes = passwordResetExpiryMinutes;
        this.clock = clock;
    }

    // ── AuthEmailNotificationPort ────────────────────────────────────────────

    @Override
    public void sendOtp(String destination, String code, OtpChannel channel) {
        if (channel != OtpChannel.EMAIL) {
            throw new UnsupportedOperationException(
                    "auth-mailer only delivers OTP over EMAIL; channel " + channel + " needs an SMS/WhatsApp provider.");
        }
        deliver(destination, MailTemplates.OTP, renderer.render(MailTemplates.OTP,base().put("code", code).build(), LayoutExtras.NONE), Map.of());
    }

    @Override
    public void sendMagicLink(String email, String link) {
        deliver(email, MailTemplates.MAGIC_LINK, renderer.render(MailTemplates.MAGIC_LINK,base().put("link", link).build(), LayoutExtras.NONE), Map.of());
    }

    @Override
    public void sendPasswordResetLink(String email, String link) {
        Map<String, Object> ctx = base().put("link", link).put("expiry", humanMinutes(passwordResetExpiryMinutes)).build();
        deliver(email, MailTemplates.PASSWORD_RESET, renderer.render(MailTemplates.PASSWORD_RESET,ctx, LayoutExtras.NONE), Map.of());
    }

    @Override
    public void sendEmailVerification(String email, String link, String code) {
        Map<String, Object> ctx = base().put("link", link).put("code", code)
                .put("linkExpiry", humanMinutes(verification.getLinkExpiryMinutes()))
                .put("codeExpiry", humanMinutes(verification.getCodeExpiryMinutes())).build();
        deliver(email, MailTemplates.VERIFY_EMAIL, renderer.render(MailTemplates.VERIFY_EMAIL,ctx, LayoutExtras.NONE), Map.of());
    }

    /** The code half of an invitation. The link half is given to the person by the owner, never emailed. */
    public void sendInvitation(String email, String name, String code, long expiryHours) {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("name", name);
        Map<String, Object> ctx = base().put("user", user).put("code", code).put("expiry", humanMinutes(expiryHours * 60)).build();
        deliver(email, MailTemplates.INVITATION, renderer.render(MailTemplates.INVITATION,ctx, LayoutExtras.NONE), Map.of());
    }

    @Override
    public void sendSecurityAlert(String email, SecurityAlert alert) {
        EventType type = switch (alert.kind()) {
            case PASSWORD_CHANGED -> EventType.PASSWORD_CHANGED;
            case PASSWORD_RESET_COMPLETE -> EventType.PASSWORD_RESET_COMPLETE;
            case MFA_ENROLLED -> EventType.MFA_ENROLLED;
            case MFA_REMOVED -> EventType.MFA_REMOVED;
            case ACCOUNT_LOCKED -> EventType.ACCOUNT_LOCKED;
        };
        sendEvent(new EventMail(email, null, null, email, type, severities.severityOf(type), alert.at(), alert.ip(), alert.device(), Map.of()));
    }

    @Override
    public void sendEmailChangedNotice(String oldEmail, String maskedNewEmail, Instant at, String ip) {
        sendEvent(new EventMail(oldEmail, null, null, oldEmail, EventType.EMAIL_CHANGED, EventSeverity.CRITICAL, at, ip, null,
                Map.of("detail", maskedNewEmail == null ? "" : maskedNewEmail)));
    }

    // ── Event mail ───────────────────────────────────────────────────────────

    public void sendEvent(EventMail m) {
        String key = renderer.hasTemplate(m.type().name()) ? m.type().name() : MailTemplates.SECURITY_EVENT;
        Map<String, String> meta = m.meta() == null ? Map.of() : m.meta();
        String[] text = MailTemplates.describe(m.type());

        Map<String, Object> event = new LinkedHashMap<>();
        event.put("title", text[0]);
        event.put("description", text[1]);
        event.put("time", WHEN.format(m.at() != null ? m.at() : clock.instant()));
        event.put("ip", m.ip());
        event.put("device", meta.getOrDefault("device", m.device()));
        event.put("location", meta.get("location"));
        event.put("city", meta.get("city"));
        event.put("region", meta.get("region"));
        event.put("country", meta.get("country"));
        event.put("detail", meta.get("detail"));
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("name", m.userName());
        user.put("email", m.userEmail());

        Map<String, Object> ctx = base().put("event", event).put("user", user)
                .put("secureAccountUrl", props.getSecureAccountUrl()).put("loginUrl", props.getLoginUrl()).build();

        Map<String, String> headers = new LinkedHashMap<>();
        LayoutExtras extras = footerFor(m.severity(), m.userId(), headers);
        // The event's own name is the type, even when it renders with the generic SECURITY_EVENT template.
        deliver(m.to(), m.type().name(), renderer.render(key, ctx, extras), headers);
    }

    /** The fixed footer for a severity: critical gets a security notice, LOW/MEDIUM the hint and unsubscribe link. */
    public LayoutExtras footerFor(EventSeverity severity, String userId) {
        return footerFor(severity, userId, new LinkedHashMap<>());
    }

    /** The footer for a template key (an event name), or none for transactional messages. Used by previews. */
    public LayoutExtras footerForKey(String key, String userId) {
        EventType type = MailTemplates.eventTypeOrNull(key);
        if (type == null && !MailTemplates.SECURITY_EVENT.equals(key)) return LayoutExtras.NONE;
        return footerFor(type == null ? EventSeverity.MEDIUM : severities.severityOf(type), userId);
    }

    private LayoutExtras footerFor(EventSeverity severity, String userId, Map<String, String> headersOut) {
        if (severity == null || severity == EventSeverity.ZERO) return LayoutExtras.NONE;
        if (severity == EventSeverity.CRITICAL) {
            String secure = props.getSecureAccountUrl();
            String html = "<strong>Security notice.</strong> This message is sent regardless of your notification settings."
                    + (secure != null
                    ? "<br>If this wasn't you, <a href=\"" + TemplateEngine.escapeHtml(secure) + "\">secure your account now</a>."
                    : "<br>If this wasn't you, change your password and contact your administrator.");
            String text = "SECURITY NOTICE: this message is sent regardless of your notification settings.\n"
                    + (secure != null ? "If this wasn't you, secure your account now: " + secure
                    : "If this wasn't you, change your password and contact your administrator.");
            return new LayoutExtras(html, text);
        }
        String hint = props.getPreferencesHint();
        StringBuilder html = new StringBuilder(TemplateEngine.escapeHtml(hint));
        StringBuilder text = new StringBuilder(hint);
        String page = props.getUnsubscribe().getPageUrl();
        if (props.getUnsubscribe().isEnabled() && unsubscribeTokens != null && userId != null) {
            String token = unsubscribeTokens.create(userId, Duration.ofDays(props.getUnsubscribe().getTokenExpiryDays()));
            if (page != null && !page.isBlank()) {
                String link = withToken(page, token);
                html.append("<br><a href=\"").append(TemplateEngine.escapeHtml(link)).append("\">Unsubscribe from these emails</a>");
                text.append("\nUnsubscribe from these emails: ").append(link);
            }
            String oneClick = props.getUnsubscribe().getOneClickUrl();
            if (oneClick != null && !oneClick.isBlank()) {
                headersOut.put("List-Unsubscribe", "<" + withToken(oneClick, token) + ">");
                headersOut.put("List-Unsubscribe-Post", "List-Unsubscribe=One-Click");
            }
        }
        return new LayoutExtras(html.toString(), text.toString());
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private TemplateContext.Builder base() {
        return TemplateContext.builder().put("app", Map.of("name", branding.appName()));
    }

    private void deliver(String to, String type, RenderedEmail mail, Map<String, String> headers) {
        EmailMessage.Builder b = EmailMessage.builder().type(type).to(to).subject(mail.subject()).html(mail.html()).text(mail.text());
        headers.forEach(b::header);
        EmailMessage message = b.build();
        sender.send(message);
        log.info("[tsk-auth/mailer] Sent '{}' to {} via {}", message.subject(), EmailAddresses.mask(message.primaryRecipient()), sender.name());
    }

    static String withToken(String url, String token) {
        return url + (url.contains("?") ? "&" : "?") + "token=" + token;
    }

    static String humanMinutes(long minutes) {
        if (minutes % 1440 == 0 && minutes >= 1440) return plural(minutes / 1440, "day");
        if (minutes % 60 == 0 && minutes >= 60) return plural(minutes / 60, "hour");
        return plural(minutes, "minute");
    }

    private static String plural(long n, String unit) {
        return n + " " + unit + (n == 1 ? "" : "s");
    }
}
