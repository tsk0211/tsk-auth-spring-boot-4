package dev.tsk.auth.provider.oauth2.util;

import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.UsernamePolicy;

import java.util.Locale;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Derives a policy-valid, unique username for OAuth2/OIDC users, who never type one in
 * themselves. Prefers the provider's display name; falls back to the email local-part.
 */
public final class UsernameGenerator {

    private static final int MAX_ATTEMPTS = 20;

    private UsernameGenerator() {}

    public static String generate(UserStore userStore, String name, String email) {
        String base = sanitize(name != null ? name : localPart(email));
        if (base.length() < UsernamePolicy.MIN_LENGTH) {
            base = pad(base);
        }

        if (UsernamePolicy.isValid(base) && !userStore.existsByUsername(base)) {
            return base;
        }

        for (int i = 0; i < MAX_ATTEMPTS; i++) {
            String candidate = withSuffix(base, String.valueOf(ThreadLocalRandom.current().nextInt(10, 100_000)));
            if (!userStore.existsByUsername(candidate)) {
                return candidate;
            }
        }

        // MAX_ATTEMPTS random collisions in a row is astronomically unlikely; fall back to a
        // millis-based suffix rather than looping forever.
        return withSuffix(base, String.valueOf(System.currentTimeMillis()));
    }

    private static String localPart(String email) {
        if (email == null) return "user";
        int at = email.indexOf('@');
        return at > 0 ? email.substring(0, at) : email;
    }

    private static String sanitize(String raw) {
        String cleaned = raw.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_.]", "");
        return cleaned.length() > UsernamePolicy.MAX_LENGTH ? cleaned.substring(0, UsernamePolicy.MAX_LENGTH) : cleaned;
    }

    private static String pad(String base) {
        String padded = base + "user";
        return padded.length() > UsernamePolicy.MAX_LENGTH ? padded.substring(0, UsernamePolicy.MAX_LENGTH) : padded;
    }

    private static String withSuffix(String base, String suffix) {
        int maxBaseLength = UsernamePolicy.MAX_LENGTH - suffix.length();
        String truncated = base.length() > maxBaseLength ? base.substring(0, maxBaseLength) : base;
        return truncated + suffix;
    }
}
