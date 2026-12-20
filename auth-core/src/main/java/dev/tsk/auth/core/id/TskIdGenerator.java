package dev.tsk.auth.core.id;

import dev.tsk.auth.core.port.IdGenerator;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Default {@link IdGenerator}: {@code prefix + time(front) + random + time(back)}.
 *
 * <ul>
 *   <li><b>Random part</b>: {@code randomLength} characters of the spec's alphabet from a
 *       per-thread {@link SecureRandom}, by rejection sampling (no modulo bias). This is the only
 *       source of uniqueness: no clock, counter or node id is involved, so instances need no
 *       coordination.</li>
 *   <li><b>Time token</b>: the generation time in milliseconds, hidden by adding a mask derived
 *       from {@code HMAC-SHA256(timeKey, random part)} (modulo the token space) and then split, so
 *       it looks like random characters and ids made together share nothing visible. Only a holder
 *       of the time key can recover it with {@link #createdAt}. It is metadata only and is never
 *       used to accept or reject an id.</li>
 * </ul>
 *
 * The time key is deliberately not the master secret: it protects nothing important, and rotating
 * the master secret must not touch ids. If none is configured, {@link #BUILT_IN_TIME_KEY} is used
 * so every deployment decodes the same way; that makes the mask obfuscation, not secrecy.
 */
public final class TskIdGenerator implements IdGenerator {

    /** Used when no time key is configured. Public on purpose: see class comment. */
    public static final byte[] BUILT_IN_TIME_KEY = {
            0x54, 0x53, 0x4B, 0x2D, 0x69, 0x64, 0x2D, 0x74,
            0x69, 0x6D, 0x65, 0x2D, 0x6B, 0x65, 0x79, 0x31
    };

    private final byte[] timeKey;
    private final LongSupplier clock;
    // SecureRandom is thread-safe, and a Mac is cheap to make per call; no ThreadLocals, so nothing
    // stays pinned to pooled threads after an app is redeployed.
    private final SecureRandom random = new SecureRandom();

    public TskIdGenerator() {
        this(BUILT_IN_TIME_KEY);
    }

    public TskIdGenerator(byte[] timeKey) {
        this(timeKey, System::currentTimeMillis);
    }

    public TskIdGenerator(byte[] timeKey, LongSupplier clock) {
        if (timeKey == null || timeKey.length < 16) {
            throw new IllegalArgumentException("id time key must be at least 16 bytes");
        }
        this.timeKey = timeKey.clone();
        this.clock = clock;
    }

    @Override
    public String generate(IdSpec spec) {
        String alphabet = spec.letters().alphabet();
        int size = alphabet.length();
        int prefixLen = spec.prefix().length();
        int timeLen = spec.timeLength();
        int frontLen = spec.timeFrontLength();
        int bodyStart = prefixLen + frontLen;
        int bodyEnd = bodyStart + spec.randomLength();

        char[] out = new char[spec.totalLength()];
        spec.prefix().getChars(0, prefixLen, out, 0);
        fillRandom(out, bodyStart, bodyEnd, alphabet);

        long modulus = spec.timeModulus();
        long token = Math.floorMod(clock.getAsLong() + mask(out, bodyStart, bodyEnd, modulus), modulus);
        writeToken(token, out, prefixLen, frontLen, bodyEnd, timeLen, alphabet);
        return new String(out);
    }

    @Override
    public Optional<Instant> createdAt(IdSpec spec, String id) {
        if (!IdFormat.matches(spec, id)) return Optional.empty();
        String alphabet = spec.letters().alphabet();
        int prefixLen = spec.prefix().length();
        int frontLen = spec.timeFrontLength();
        int bodyStart = prefixLen + frontLen;
        int bodyEnd = bodyStart + spec.randomLength();
        long modulus = spec.timeModulus();

        char[] chars = id.toCharArray();
        long token = 0;
        for (int i = prefixLen; i < bodyStart; i++) token = token * alphabet.length() + alphabet.indexOf(chars[i]);
        for (int i = bodyEnd; i < chars.length; i++) token = token * alphabet.length() + alphabet.indexOf(chars[i]);

        long millis = Math.floorMod(token - mask(chars, bodyStart, bodyEnd, modulus), modulus);
        return Optional.of(Instant.ofEpochMilli(millis));
    }

    // ── random part ──────────────────────────────────────────────────────────────────

    /** Rejection sampling: bytes at or above the largest multiple of {@code size} are skipped. */
    private void fillRandom(char[] out, int from, int to, String alphabet) {
        int size = alphabet.length();
        int limit = (256 / size) * size;
        SecureRandom rnd = random;
        byte[] buffer = new byte[(to - from) + 8];
        int filled = from;
        while (filled < to) {
            rnd.nextBytes(buffer);
            for (int i = 0; i < buffer.length && filled < to; i++) {
                int v = buffer[i] & 0xFF;
                if (v < limit) out[filled++] = alphabet.charAt(v % size);
            }
        }
    }

    // ── time token ───────────────────────────────────────────────────────────────────

    private long mask(char[] chars, int from, int to, long modulus) {
        Mac m = newMac(timeKey);
        byte[] body = new byte[to - from];
        for (int i = 0; i < body.length; i++) body[i] = (byte) chars[from + i];
        byte[] h = m.doFinal(body);
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (h[i] & 0xFF);
        return (v >>> 1) % modulus;
    }

    /** Writes {@code token} as {@code timeLen} big-endian digits: first {@code frontLen} before the body, rest after. */
    private static void writeToken(long token, char[] out, int prefixLen, int frontLen,
                                   int bodyEnd, int timeLen, String alphabet) {
        int size = alphabet.length();
        char[] digits = new char[timeLen];
        long rest = token;
        for (int i = timeLen - 1; i >= 0; i--) {
            digits[i] = alphabet.charAt((int) (rest % size));
            rest /= size;
        }
        System.arraycopy(digits, 0, out, prefixLen, frontLen);
        System.arraycopy(digits, frontLen, out, bodyEnd, timeLen - frontLen);
    }

    private static Mac newMac(byte[] key) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
