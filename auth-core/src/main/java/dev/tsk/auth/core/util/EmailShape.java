package dev.tsk.auth.core.util;

/**
 * Cheap, linear-time checks of what an email address looks like. Written as plain loops rather than regular
 * expressions so a long or hostile input can never cause regex backtracking. The mail server stays the final
 * judge of deliverability.
 */
public final class EmailShape {

    /** The longest address accepted anywhere (RFC 5321 path limit). */
    public static final int MAX_LENGTH = 320;

    private static final String FORBIDDEN = "<>()[],;:\\\"";

    private EmailShape() {}

    /**
     * One {@code @}; a non-empty local part; a domain with a dot that is neither its first nor its last character;
     * and no whitespace, quote, angle bracket, bracket, comma, semicolon, colon or backslash anywhere.
     */
    public static boolean isSimple(String address) {
        if (address == null || address.length() > MAX_LENGTH) return false;
        int at = -1;
        for (int i = 0; i < address.length(); i++) {
            char c = address.charAt(i);
            if (isAsciiSpace(c) || FORBIDDEN.indexOf(c) >= 0) return false;
            if (c == '@') {
                if (at >= 0) return false;
                at = i;
            }
        }
        if (at < 1) return false;
        int domainStart = at + 1;
        int lastAllowedDot = address.length() - 2;
        return lastAllowedDot > domainStart && address.lastIndexOf('.', lastAllowedDot) > domainStart;
    }

    /**
     * One {@code @}, no whitespace, a non-empty local part, and a domain of two or more non-empty dot-separated
     * labels (so no {@code a@@b.c}, {@code a@b..c} or {@code a@.b}).
     */
    public static boolean hasDottedDomain(String address) {
        if (address == null || address.length() > MAX_LENGTH) return false;
        int at = address.indexOf('@');
        if (at < 1 || address.indexOf('@', at + 1) >= 0) return false;
        int labels = 0;
        int labelLength = 0;
        for (int i = 0; i < address.length(); i++) {
            char c = address.charAt(i);
            if (isAsciiSpace(c)) return false;
            if (i <= at) continue;
            if (c == '.') {
                if (labelLength == 0) return false;
                labels++;
                labelLength = 0;
            } else {
                labelLength++;
            }
        }
        return labelLength > 0 && labels >= 1;
    }

    /** The characters {@code \s} matches in a Java regex: space, tab, newline, vertical tab, form feed, return. */
    static boolean isAsciiSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r';
    }
}
