package dev.tsk.email.support;

import java.util.Locale;

/**
 * Address validation, normalisation and masking, plus the header-injection guard used everywhere an
 * address, subject, name or custom header enters a message.
 */
public final class EmailAddresses {

    // Deliberately simple: one @, no whitespace/control/quote/angle/list characters, a dot in the domain.
    // The full RFC 5322 grammar is a footgun here; the mail server is the final judge of deliverability.
    // Checked with a loop rather than a regex so a long or hostile input cannot cause backtracking.
    private static final String FORBIDDEN = "<>()[],;:\\\"";

    private static final int MAX_LENGTH = 320;

    private EmailAddresses() {}

    /** Trims and lower-cases the domain part (the local part is case-sensitive in theory, so it is kept). */
    public static String normalize(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        int at = s.lastIndexOf('@');
        return at < 0 ? s : s.substring(0, at + 1) + s.substring(at + 1).toLowerCase(Locale.ROOT);
    }

    public static boolean isValid(String address) {
        if (address == null || address.length() > MAX_LENGTH) return false;
        int at = -1;
        for (int i = 0; i < address.length(); i++) {
            char c = address.charAt(i);
            if (c == ' ' || c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r' || FORBIDDEN.indexOf(c) >= 0) {
                return false;
            }
            if (c == '@') {
                if (at >= 0) return false;
                at = i;
            }
        }
        if (at < 1) return false;
        int lastAllowedDot = address.length() - 2;
        return lastAllowedDot > at + 1 && address.lastIndexOf('.', lastAllowedDot) > at + 1;
    }

    /** Normalises and validates; throws IllegalArgumentException (never echoing the address) if unusable. */
    public static String requireValid(String raw) {
        rejectLineBreaks("email address", raw);
        String normalized = normalize(raw);
        if (!isValid(normalized)) throw new IllegalArgumentException("Invalid email address");
        return normalized;
    }

    /** Rejects CR/LF and other control characters. The message never echoes the value. */
    public static void rejectLineBreaks(String what, String value) {
        if (value == null) return;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\r' || c == '\n' || Character.isISOControl(c)) {
                throw new IllegalArgumentException(what + " must not contain line breaks or control characters");
            }
        }
    }

    /** Removes CR/LF and other control characters (used where rejecting would drop a legitimate message). */
    public static String stripLineBreaks(String value) {
        if (value == null) return null;
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            sb.append(Character.isISOControl(c) ? ' ' : c);
        }
        return sb.toString().replaceAll(" {2,}", " ").trim();
    }

    /** {@code alice@example.com} becomes {@code a***@example.com}. Safe to log. */
    public static String mask(String address) {
        if (address == null) return "***";
        int at = address.lastIndexOf('@');
        if (at < 1) return "***";
        return address.charAt(0) + "***" + address.substring(at);
    }
}
