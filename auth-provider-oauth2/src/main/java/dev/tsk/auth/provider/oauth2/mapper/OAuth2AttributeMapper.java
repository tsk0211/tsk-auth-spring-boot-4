package dev.tsk.auth.provider.oauth2.mapper;

import java.util.Map;

/**
 * Maps OAuth2 provider-specific attribute keys to a common structure.
 * Each provider returns user info under different field names.
 *
 * Register a @Bean implementing this interface to support additional providers.
 */
public interface OAuth2AttributeMapper {

    /** Provider registration ID (e.g. "google", "github", "facebook"). */
    String provider();

    String extractProviderId(Map<String, Object> attributes);

    String extractEmail(Map<String, Object> attributes);

    String extractName(Map<String, Object> attributes);

    String extractAvatar(Map<String, Object> attributes);

    /**
     * Whether the provider itself asserts this login's email address is verified — the OIDC
     * standard {@code email_verified} claim, where the provider sends one. Used to decide whether
     * a login can be auto-linked to an existing account with the same email (see
     * CustomOAuth2UserService/CustomOidcUserService) rather than failing on the email's unique
     * constraint. Defaults to {@code false} — a provider that doesn't override this (or has no
     * reliable verification signal at all, e.g. GitHub's primary {@code /user} object, Facebook's
     * Graph API) can never trigger auto-linking by accident. Only override this where the provider
     * genuinely hands you a trustworthy verified flag.
     */
    default boolean extractEmailVerified(Map<String, Object> attributes) {
        return false;
    }

    /** Shared parsing for the {@code email_verified} claim — some providers serialize it as a
     *  JSON boolean, others (depending on how the token was re-serialized on the way here) as the
     *  string {@code "true"}/{@code "false"}. Anything else (missing, null, unexpected type) reads
     *  as unverified — never assume verified on ambiguous input. */
    static boolean parseVerifiedFlag(Object value) {
        if (value instanceof Boolean b) return b;
        if (value instanceof String s) return Boolean.parseBoolean(s);
        return false;
    }
}
