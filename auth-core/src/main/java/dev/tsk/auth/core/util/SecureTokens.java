package dev.tsk.auth.core.util;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Unguessable one-time secrets (password-reset links and the like). These are credentials, not
 * identifiers: they carry no prefix, no embedded time and are stored only as a hash. Identifiers
 * come from {@code IdGenerator}.
 */
public final class SecureTokens {

    private static final SecureRandom RANDOM = new SecureRandom();

    private SecureTokens() {}

    /** {@code length} uniformly random decimal digits: a short code a person types (stored only as a keyed hash). */
    public static String newDigits(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.append((char) ('0' + RANDOM.nextInt(10)));
        return sb.toString();
    }

    /** 32 random bytes (256 bits), URL-safe base64 without padding: 43 characters. */
    public static String newToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
