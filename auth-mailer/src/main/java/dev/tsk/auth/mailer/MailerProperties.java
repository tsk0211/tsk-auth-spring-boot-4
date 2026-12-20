package dev.tsk.auth.mailer;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code tsk.auth.email.*}: the auth-specific mail settings. Delivery itself (provider, from-address, SMTP,
 * queue, branding, template folder) lives in tsk-email's {@code tsk.email.*} and {@code spring.mail.*}.
 *
 * <pre>
 * tsk.auth.email:
 *   preferences-hint: "Don't want these emails? ..."      # footer line on every non-critical alert
 *   secure-account-url: https://app.example.com/security  # "secure your account" link on critical alerts
 *   login-url: https://app.example.com/login              # button in the "your account is ready" mail
 *   alerts.enabled: true
 *   unsubscribe:
 *     enabled: true
 *     page-url: https://app.example.com/unsubscribe       # frontend page; it POSTs ?token= to /v1/auth/notifications/optouts
 *     one-click-url: https://api.example.com/v1/auth/notifications/optouts   # optional; adds List-Unsubscribe headers
 *     token-expiry-days: 30
 * </pre>
 */
@ConfigurationProperties(prefix = "tsk.auth.email")
public class MailerProperties {

    public static final String DEFAULT_PREFERENCES_HINT =
            "Don't want these emails? Open Settings → Preferences → Security and set notifications to "
                    + "Critical only, or contact your administrator.";

    private String preferencesHint = DEFAULT_PREFERENCES_HINT;
    private String secureAccountUrl;
    private String loginUrl;
    private final Alerts alerts = new Alerts();
    private final Unsubscribe unsubscribe = new Unsubscribe();
    private final Invitation invitation = new Invitation();

    public String getPreferencesHint() { return preferencesHint; }
    public void setPreferencesHint(String preferencesHint) { this.preferencesHint = preferencesHint; }
    public String getSecureAccountUrl() { return secureAccountUrl; }
    public void setSecureAccountUrl(String secureAccountUrl) { this.secureAccountUrl = secureAccountUrl; }
    public String getLoginUrl() { return loginUrl; }
    public void setLoginUrl(String loginUrl) { this.loginUrl = loginUrl; }
    public Alerts getAlerts() { return alerts; }
    public Unsubscribe getUnsubscribe() { return unsubscribe; }
    public Invitation getInvitation() { return invitation; }

    public static class Alerts {
        /** Email account and security events by severity. Effective only when a real provider is configured. */
        private boolean enabled = true;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
    }

    /**
     * Account invitations: the owner creates an account for a person, hands them a link, and the person's email gets the
     * code. Both are needed to accept, so a leaked link or a read mailbox alone gets nobody in.
     */
    public static class Invitation {
        private boolean enabled = true;
        /** How long the link and the code stay valid. */
        private long expiryHours = 72;
        /** Frontend page (path under email-verification.url-base) that reads {@code ?token=}, asks for the code and a new password. */
        private String linkPath = "/auth/accept-invitation";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public long getExpiryHours() { return expiryHours; }
        public void setExpiryHours(long expiryHours) { this.expiryHours = expiryHours; }
        public String getLinkPath() { return linkPath; }
        public void setLinkPath(String linkPath) { this.linkPath = linkPath; }
    }

    public static class Unsubscribe {
        private boolean enabled = true;
        /** Frontend page that reads {@code ?token=} and POSTs it to {@code /v1/auth/notifications/optouts}. */
        private String pageUrl;
        /** Public URL of {@code POST /v1/auth/notifications/optouts} on this service; enables the one-click List-Unsubscribe headers. */
        private String oneClickUrl;
        private long tokenExpiryDays = 30;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getPageUrl() { return pageUrl; }
        public void setPageUrl(String pageUrl) { this.pageUrl = pageUrl; }
        public String getOneClickUrl() { return oneClickUrl; }
        public void setOneClickUrl(String oneClickUrl) { this.oneClickUrl = oneClickUrl; }
        public long getTokenExpiryDays() { return tokenExpiryDays; }
        public void setTokenExpiryDays(long tokenExpiryDays) { this.tokenExpiryDays = tokenExpiryDays; }
    }
}
