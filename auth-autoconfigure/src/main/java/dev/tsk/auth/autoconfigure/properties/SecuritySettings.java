package dev.tsk.auth.autoconfigure.properties;

import java.util.ArrayList;
import java.util.List;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Security}; use that type in application code.
 */
public class SecuritySettings {
    /** Set to false in dev to permit all requests without auth. */
    private boolean enabled = true;

    /**
     * Extra endpoints reachable without authentication on tsk-auth's security chain, for optional
     * modules or apps that add their own public endpoint under {@code /v1/auth/**} (the API base path), {@code /oauth/**},
     * {@code /oauth2/**}, {@code /login/oauth2/**} or {@code /.well-known/**}. Spring path patterns.
     *
     * Validated at startup (see PublicPathsValidator): a pattern that would also open any protected
     * endpoint (admin, accounts, sessions, factors, notifications, ...) — e.g. {@code /v1/auth/**} — or that lies
     * outside the URL space this chain handles (e.g. {@code /health}, which never reaches it) fails startup.
     *
     * Example: tsk.auth.security.public-paths=/v1/auth/partner/callback,/v1/auth/webhooks/**
     */
    private List<String> publicPaths = new ArrayList<>();

    /**
     * Strict mode: refuse requests from a user whose email is not verified (token claim {@code email_verified}),
     * on the paths listed in {@code verified-email-required-paths} (every path if that list is empty), except
     * verification, logout, refresh and the user's own profile and email paths. This is the single switch for
     * the feature. Off by default. Turn it on only once email verification can actually be delivered
     * (auth-mailer with a real provider), otherwise nobody can ever become verified. Responds 403 {@code EMAIL_NOT_VERIFIED}.
     * Machine (client-credentials) tokens are not affected.
     */
    private boolean requireVerifiedEmail = false;

    /**
     * Which requests need a verified email once {@code require-verified-email} is on: Ant-style paths, each
     * optionally prefixed with an HTTP method ({@code /api/orders/**}, {@code POST:/api/payments/**}). Anything
     * not listed stays open to unverified users. Empty (the default) means every request except the exempt paths.
     */
    private List<String> verifiedEmailRequiredPaths = new ArrayList<>();

    /** Extra Ant-style paths an unverified user may still use in strict mode (added to the built-in ones). */
    private List<String> verifiedEmailExemptPaths = new ArrayList<>();

    public boolean isRequireVerifiedEmail() { return requireVerifiedEmail; }
    public void setRequireVerifiedEmail(boolean v) { this.requireVerifiedEmail = v; }
    public List<String> getVerifiedEmailRequiredPaths() { return verifiedEmailRequiredPaths; }
    public void setVerifiedEmailRequiredPaths(List<String> v) { this.verifiedEmailRequiredPaths = v != null ? v : new ArrayList<>(); }
    public List<String> getVerifiedEmailExemptPaths() { return verifiedEmailExemptPaths; }
    public void setVerifiedEmailExemptPaths(List<String> v) { this.verifiedEmailExemptPaths = v != null ? v : new ArrayList<>(); }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public List<String> getPublicPaths() { return publicPaths; }
    public void setPublicPaths(List<String> publicPaths) { this.publicPaths = publicPaths; }
}
