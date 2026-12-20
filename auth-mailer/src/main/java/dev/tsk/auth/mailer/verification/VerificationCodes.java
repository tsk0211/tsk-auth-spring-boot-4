package dev.tsk.auth.mailer.verification;

import dev.tsk.auth.mailer.EmailVerificationProperties;
import dev.tsk.auth.mailer.support.Tokens;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * The short code a user types: how it is generated, how typed input is read back, and the optional keyed check digits.
 *
 * The ALPHANUMERIC alphabet is digits 2-9 and consonants B C D F G H J K M N P Q R S T V W X Z: nothing that can be
 * mistaken for another character (no 0/O, 1/I/L) and no vowels, so a random code cannot spell a word. That is 27
 * symbols, about 28 bits for six characters against 20 bits for six digits.
 */
public final class VerificationCodes {

    static final String DIGITS = "0123456789";
    static final String SAFE = "23456789BCDFGHJKMNPQRSTVWXZ";
    private static final SecureRandom RANDOM = new SecureRandom();

    private VerificationCodes() {}

    /** A uniformly random code. With {@code noRepeatLetters} no letter is followed by the same letter. */
    public static String generate(EmailVerificationProperties.Code config) {
        boolean digitsOnly = config.getCharset() == EmailVerificationProperties.Code.Charset.DIGITS;
        String alphabet = digitsOnly ? DIGITS : SAFE;
        StringBuilder sb = new StringBuilder(config.getLength());
        char previous = 0;
        while (sb.length() < config.getLength()) {
            char c = alphabet.charAt(RANDOM.nextInt(alphabet.length()));
            if (!digitsOnly && config.isNoRepeatLetters() && c == previous && Character.isLetter(c)) continue;
            sb.append(c);
            previous = c;
        }
        return sb.toString();
    }

    /** What the user typed, reduced to the code part: trimmed, spaces removed, upper-cased. Keeps a "-" separator. */
    public static String normalize(String typed) {
        if (typed == null) return "";
        return typed.replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
    }

    /** A typed code split into the code and the check digits after "-" (empty when there are none). */
    public record Parsed(String code, String tag) {}

    public static Parsed parse(String typed) {
        String s = normalize(typed).replace('–', '-').replace('—', '-');
        int dash = s.indexOf('-');
        return dash < 0 ? new Parsed(s, "") : new Parsed(s.substring(0, dash), s.substring(dash + 1));
    }

    /** The check digits for a code: keyed, and bound to the token, user and address, so they cannot be reused or guessed. */
    public static String tag(byte[] key, String tokenId, String userId, String email, String code, int digits) {
        if (digits <= 0) return "";
        byte[] mac = Tokens.hmacSha256(key, "tag|" + tokenId + "|" + userId + "|" + email + "|" + code);
        long n = ((mac[0] & 0xFFL) << 24) | ((mac[1] & 0xFFL) << 16) | ((mac[2] & 0xFFL) << 8) | (mac[3] & 0xFFL);
        long mod = 1;
        for (int i = 0; i < digits; i++) mod *= 10;
        return String.format("%0" + digits + "d", n % mod);
    }

    /** The code as it is shown in the email: the code, then "-" and the check digits when they are on. */
    public static String display(String code, String tag) {
        return tag.isEmpty() ? code : code + "-" + tag;
    }

    static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
