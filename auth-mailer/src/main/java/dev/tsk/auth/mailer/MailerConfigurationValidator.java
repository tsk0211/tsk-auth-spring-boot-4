package dev.tsk.auth.mailer;

import dev.tsk.email.support.EmailAddresses;
import dev.tsk.email.template.TemplateEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;

/**
 * Fails startup, with a message that says what to set, for every configuration that would otherwise produce a
 * silently broken or insecure setup, like the other tsk-auth modules do.
 */
public class MailerConfigurationValidator implements InitializingBean {

    private static final Logger log = LoggerFactory.getLogger(MailerConfigurationValidator.class);

    private final MailerProperties mailer;
    private final EmailVerificationProperties verification;
    private final Environment env;

    public MailerConfigurationValidator(MailerProperties mailer, EmailVerificationProperties verification, Environment env) {
        this.mailer = mailer;
        this.verification = verification;
        this.env = env;
    }

    @Override
    public void afterPropertiesSet() {
        boolean realProvider = !"none".equalsIgnoreCase(env.getProperty("tsk.email.provider", "none").trim());
        boolean strictVerifiedEmail = env.getProperty("tsk.auth.security.require-verified-email", Boolean.class, false);

        if (strictVerifiedEmail && !realProvider) {
            log.warn("[tsk-auth/mailer] tsk.auth.security.require-verified-email=true but tsk.email.provider=none: "
                    + "no verification email can be sent, so every user who needs a verified address is locked out. "
                    + "Set tsk.email.provider=smtp, or switch the strict mode off.");
        }

        String hint = mailer.getPreferencesHint();
        if (hint == null || hint.isBlank() || hint.length() > 500) {
            throw fail("tsk.auth.email.preferences-hint must be 1-500 characters (it is the line that tells a recipient how to stop these emails).");
        }
        EmailAddresses.rejectLineBreaks("tsk.auth.email.preferences-hint", hint);
        requireHttp("tsk.auth.email.secure-account-url", mailer.getSecureAccountUrl());
        requireHttp("tsk.auth.email.login-url", mailer.getLoginUrl());
        requireHttp("tsk.auth.email.unsubscribe.page-url", mailer.getUnsubscribe().getPageUrl());
        requireHttp("tsk.auth.email.unsubscribe.one-click-url", mailer.getUnsubscribe().getOneClickUrl());
        var invitation = mailer.getInvitation();
        if (invitation.getExpiryHours() < 1) throw fail("tsk.auth.email.invitation.expiry-hours must be at least 1.");
        String invLink = invitation.getLinkPath();
        if (invLink == null || !invLink.startsWith("/") || invLink.contains(" ") || invLink.contains("\n") || invLink.contains("\r")) {
            throw fail("tsk.auth.email.invitation.link-path must start with / (for example /auth/accept-invitation).");
        }
        var code = verification.getCode();
        if (code.getLength() < 4 || code.getLength() > 10) throw fail("tsk.auth.email-verification.code.length must be between 4 and 10.");
        if (code.getCheckTagLength() < 0 || code.getCheckTagLength() > 8) throw fail("tsk.auth.email-verification.code.check-tag-length must be between 0 and 8.");
        String sameSite = code.getHandleSameSite();
        if (sameSite == null || !(sameSite.equalsIgnoreCase("Lax") || sameSite.equalsIgnoreCase("Strict") || sameSite.equalsIgnoreCase("None"))) {
            throw fail("tsk.auth.email-verification.code.handle-same-site must be Lax, Strict or None.");
        }
        if (mailer.getUnsubscribe().getTokenExpiryDays() < 1) {
            throw fail("tsk.auth.email.unsubscribe.token-expiry-days must be at least 1.");
        }

        if (verification.getRequired() == EmailVerificationProperties.Required.HARD) {
            // Refuse rather than silently behave like SOFT: a security setting must not be ignored.
            throw fail("tsk.auth.email-verification.required=HARD is not supported. Use SOFT and set "
                    + "tsk.auth.security.require-verified-email=true with the paths that need a verified email, or OFF.");
        }
        if (verification.getMaxCodeAttempts() < 1) {
            throw fail("tsk.auth.email-verification.max-code-attempts must be at least 1.");
        }
        if (verification.getLinkExpiryMinutes() < 1 || verification.getCodeExpiryMinutes() < 1) {
            throw fail("tsk.auth.email-verification link/code expiry must be at least 1 minute.");
        }
        String linkPath = verification.getLinkPath();
        if (linkPath == null || !linkPath.startsWith("/") || linkPath.contains("\r") || linkPath.contains("\n") || linkPath.contains(" ")) {
            throw fail("tsk.auth.email-verification.link-path must start with / (for example /auth/verify-email).");
        }

        if (!realProvider) return;

        boolean masterSecret = env.getProperty("tsk.auth.jwt.master-secret", "").isBlank() == false;
        if (verification.isActive()) {
            String base = verification.getUrlBase();
            if (base == null || base.isBlank()) {
                throw fail("tsk.auth.email-verification.url-base is required (your frontend's base URL, "
                        + "e.g. https://app.example.com), or set tsk.auth.email-verification.required=OFF.");
            }
            requireHttp("tsk.auth.email-verification.url-base", base);
            if (verification.sendsCode() && !masterSecret) {
                throw fail("tsk.auth.email-verification.mode=" + verification.getMode()
                        + " needs the master secret (tsk.auth.jwt.master-secret) to key the code hash.");
            }
        }
        if (invitation.isEnabled()) {
            String base = verification.getUrlBase();
            if (base == null || base.isBlank()) {
                throw fail("tsk.auth.email-verification.url-base is required for account invitations (your frontend's base URL), "
                        + "or set tsk.auth.email.invitation.enabled=false.");
            }
            requireHttp("tsk.auth.email-verification.url-base", base);
            if (!masterSecret) {
                throw fail("tsk.auth.email.invitation needs the master secret (tsk.auth.jwt.master-secret) to key the code hash, "
                        + "or set tsk.auth.email.invitation.enabled=false.");
            }
        }
        if (mailer.getAlerts().isEnabled() && mailer.getUnsubscribe().isEnabled()) {
            String page = mailer.getUnsubscribe().getPageUrl();
            if (page == null || page.isBlank()) {
                throw fail("tsk.auth.email.unsubscribe.page-url is required: non-critical emails must carry a way to stop them "
                        + "(your frontend page that POSTs the token to /v1/auth/notifications/optouts). "
                        + "Set it, or set tsk.auth.email.unsubscribe.enabled=false to send only the preferences hint.");
            }
            if (!masterSecret) {
                throw fail("tsk.auth.email.unsubscribe needs the master secret (tsk.auth.jwt.master-secret) to sign unsubscribe links, "
                        + "or set tsk.auth.email.unsubscribe.enabled=false.");
            }
        }
    }

    private static void requireHttp(String property, String value) {
        if (value == null || value.isBlank()) return;
        EmailAddresses.rejectLineBreaks(property, value);
        if (!TemplateEngine.isHttpUrl(value.strip())) {
            throw fail(property + " must be an http(s) URL.");
        }
    }

    private static IllegalStateException fail(String message) {
        return new IllegalStateException("[tsk-auth/mailer] " + message);
    }
}
