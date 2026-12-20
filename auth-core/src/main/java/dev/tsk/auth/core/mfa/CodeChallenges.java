package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The server-held, send-a-code kind of second factor (email, SMS): makes a code, remembers it safely on the
 * {@link Factor}, and checks what the user types back. A provider supplies how a code is made and delivered;
 * everything that must be right about storing and checking it lives here once.
 *
 * <ul>
 *   <li>Only an HMAC of the code is stored (keyed with a key derived from the master secret: a short code is
 *       brute-forceable against a bare hash), never the code.</li>
 *   <li>A code is <b>bound</b> to what asked for it (one login attempt, the enrolment, a step-up check) and to
 *       the factor, so a code mailed for one does not open another.</li>
 *   <li>It expires, is burned after {@code maxAttempts} wrong guesses, and is burned by a success (single use).
 *       Attempts are persisted, so they count across requests.</li>
 *   <li>Asking again for the same binding within the resend cooldown sends nothing new.</li>
 * </ul>
 *
 * The factor's {@code data} holds {@code codeHash, codeExpires, codeSent, codeBinding, attempts}.
 */
public class CodeChallenges {

    static final String HASH = "codeHash";
    static final String EXPIRES = "codeExpires";
    static final String SENT = "codeSent";
    static final String BINDING = "codeBinding";
    static final String ATTEMPTS = "attempts";

    public record Settings(Duration expiry, int maxAttempts, Duration resendCooldown) {}

    private final FactorStore factors;
    private final byte[] key;
    private final String purpose;
    private final Settings settings;
    private final Clock clock;

    /** @param purpose names the kind of factor in the hash ("email", "sms"), so one kind's hash is useless for another */
    public CodeChallenges(FactorStore factors, byte[] key, String purpose, Settings settings, Clock clock) {
        if (key == null || key.length == 0) {
            throw new IllegalStateException("[tsk-auth] the " + purpose + " second factor needs the master secret "
                    + "(tsk.auth.jwt.master-secret) to key the code hash.");
        }
        this.factors  = factors;
        this.key      = key;
        this.purpose  = purpose;
        this.settings = settings;
        this.clock    = clock;
    }

    public Duration expiry() { return settings.expiry(); }

    /** Seconds until a code for {@code binding} may be sent again, if one went out too recently. */
    public OptionalLong cooldownRemainingSeconds(Factor factor, String binding) {
        Instant sent = parse(factor.data(SENT));
        if (sent == null || factor.data(HASH) == null || !binding.equals(factor.data(BINDING))) return OptionalLong.empty();
        Instant until = sent.plus(settings.resendCooldown());
        Instant now = clock.instant();
        return until.isAfter(now) ? OptionalLong.of(Duration.between(now, until).toSeconds() + 1) : OptionalLong.empty();
    }

    /**
     * Makes a code, records its hash on the factor (saved to the store when {@code persist}) and hands the code to
     * {@code deliver}. Returns false if delivery threw; the code is then of no use to anyone.
     */
    public boolean issue(Factor factor, String binding, boolean persist, Supplier<String> generator, Consumer<String> deliver) {
        String code = generator.get();
        Instant now = clock.instant();
        factor.data(HASH, hash(factor, binding, normalize(code)));
        factor.data(EXPIRES, now.plus(settings.expiry()).toString());
        factor.data(SENT, now.toString());
        factor.data(BINDING, binding);
        factor.data(ATTEMPTS, "0");
        if (persist) factors.save(factor);
        try {
            deliver.accept(code);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** True if {@code typed} is the live code for {@code binding}; counts the guess and burns the code when due. */
    public boolean check(Factor factor, String typed, String binding) {
        String stored = factor.data(HASH);
        Instant expires = parse(factor.data(EXPIRES));
        if (stored == null || expires == null || typed == null || typed.isBlank()) return false;

        if (!expires.isAfter(clock.instant()) || attempts(factor) >= settings.maxAttempts()) {
            burn(factor);
            return false;
        }
        String candidate = hash(factor, binding, normalize(typed));
        if (MessageDigest.isEqual(stored.getBytes(StandardCharsets.UTF_8), candidate.getBytes(StandardCharsets.UTF_8))) {
            burn(factor);
            return true;
        }
        factor.data(ATTEMPTS, Integer.toString(attempts(factor) + 1));
        if (attempts(factor) >= settings.maxAttempts()) burn(factor);   // that guess was the last one allowed
        factors.save(factor);
        return false;
    }

    /** What the user typed, reduced to the code: spaces removed, upper-cased. */
    public static String normalize(String typed) {
        return typed == null ? "" : typed.replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
    }

    private void burn(Factor factor) {
        factor.getData().remove(HASH);
        factor.getData().remove(EXPIRES);
        factor.getData().remove(SENT);
        factor.getData().remove(BINDING);
        factor.getData().remove(ATTEMPTS);
        factors.save(factor);
    }

    private String hash(Factor factor, String binding, String code) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(
                    ("mfa-" + purpose + "|" + factor.getId() + "|" + binding + "|" + code).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static int attempts(Factor factor) {
        try {
            return Integer.parseInt(factor.data(ATTEMPTS));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static Instant parse(String s) {
        try {
            return s == null ? null : Instant.parse(s);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
