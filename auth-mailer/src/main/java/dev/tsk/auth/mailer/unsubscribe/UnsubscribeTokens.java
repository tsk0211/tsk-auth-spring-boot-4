package dev.tsk.auth.mailer.unsubscribe;

import dev.tsk.auth.mailer.support.Tokens;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;

/**
 * Signed, expiring, single-purpose unsubscribe tokens. Nothing is stored: the token carries the user id and an
 * expiry and is protected by an HMAC under a key derived from the master secret for this purpose only, so a
 * token cannot be forged, altered, extended, or used for anything else.
 *
 * Format: {@code v1.<base64url userId>.<expiry epoch seconds>.<base64url mac>}.
 *
 * Using a token twice is harmless: unsubscribing sets the same threshold again.
 */
public class UnsubscribeTokens {

    static final String PURPOSE = "email-unsubscribe";
    private static final int MAX_LENGTH = 512;

    private final byte[] key;
    private final Clock clock;

    public UnsubscribeTokens(byte[] key, Clock clock) {
        if (key == null || key.length == 0) throw new IllegalArgumentException("an unsubscribe signing key is required");
        this.key = key.clone();
        this.clock = clock;
    }

    public String create(String userId, Duration validFor) {
        long expiry = clock.instant().plus(validFor).getEpochSecond();
        String id = Base64.getUrlEncoder().withoutPadding().encodeToString(userId.getBytes(StandardCharsets.UTF_8));
        return "v1." + id + "." + expiry + "." + mac(id, expiry);
    }

    /** @return the user id if the token is genuine and unexpired, otherwise empty. */
    public Optional<String> verify(String token) {
        if (token == null || token.isBlank() || token.length() > MAX_LENGTH) return Optional.empty();
        String[] parts = token.strip().split("\\.", -1);
        if (parts.length != 4 || !"v1".equals(parts[0])) return Optional.empty();
        long expiry;
        try {
            expiry = Long.parseLong(parts[2]);
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
        boolean macOk = MessageDigest.isEqual(mac(parts[1], expiry).getBytes(StandardCharsets.UTF_8),
                parts[3].getBytes(StandardCharsets.UTF_8));
        if (!macOk || clock.instant().getEpochSecond() >= expiry) return Optional.empty();
        try {
            String userId = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            return userId.isBlank() ? Optional.empty() : Optional.of(userId);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private String mac(String encodedUserId, long expiry) {
        byte[] raw = Tokens.hmacSha256(key, "v1|" + PURPOSE + "|" + encodedUserId + "|" + expiry);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }
}
