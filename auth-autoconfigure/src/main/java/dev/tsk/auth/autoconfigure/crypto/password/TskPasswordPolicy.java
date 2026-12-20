package dev.tsk.auth.autoconfigure.crypto.password;

import dev.tsk.auth.core.password.PasswordPolicy;
import dev.tsk.auth.core.password.PasswordViolation;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The built-in {@link PasswordPolicy}: length, character variety, a common-password list and no part of the
 * account's own identity. Runs locally; it never calls out to a breach service.
 */
public class TskPasswordPolicy implements PasswordPolicy {

    /** The rules, as set by {@link PasswordPolicyProperties}. */
    public record Rules(int minLength, int maxBytes, int minCharacterClasses, boolean rejectCommon, boolean rejectIdentity) {
        public static final Rules DEFAULT = new Rules(8, 72, 2, true, true);

        public Rules {
            if (minLength < 1) throw new IllegalArgumentException("min-length must be at least 1");
            if (maxBytes < minLength) throw new IllegalArgumentException("max-bytes must not be below min-length");
            if (minCharacterClasses < 0 || minCharacterClasses > 4) {
                throw new IllegalArgumentException("min-character-classes must be 0 to 4");
            }
        }
    }

    private static final int MIN_IDENTITY_LENGTH = 4;
    private static volatile TskPasswordPolicy defaults;

    private final Rules rules;
    private final Set<String> common;

    public TskPasswordPolicy(Rules rules, Set<String> common) {
        this.rules = rules;
        this.common = Set.copyOf(common);
    }

    /** The default rules with the bundled list, for code that runs outside a Spring context. */
    public static TskPasswordPolicy defaults() {
        TskPasswordPolicy d = defaults;
        if (d == null) {
            d = new TskPasswordPolicy(Rules.DEFAULT, CommonPasswordList.bundled());
            defaults = d;
        }
        return d;
    }

    @Override
    public List<PasswordViolation> check(String password, Collection<String> identity) {
        List<PasswordViolation> out = new ArrayList<>();
        if (password == null || password.length() < rules.minLength()) {
            out.add(new PasswordViolation(PasswordViolation.TOO_SHORT,
                    "Password must be at least " + rules.minLength() + " characters"));
            return out;
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > rules.maxBytes()) {
            out.add(new PasswordViolation(PasswordViolation.TOO_LONG, "Password is too long"));
            return out;
        }
        if (characterClasses(password) < rules.minCharacterClasses()) {
            out.add(new PasswordViolation(PasswordViolation.TOO_SIMPLE, "Password must mix at least "
                    + rules.minCharacterClasses() + " of: lower case, upper case, digits, symbols"));
        }
        String lower = password.toLowerCase(Locale.ROOT);
        if (rules.rejectCommon() && common.contains(lower)) {
            out.add(new PasswordViolation(PasswordViolation.TOO_COMMON, "This password is too common"));
        }
        if (rules.rejectIdentity() && containsIdentity(lower, identity)) {
            out.add(new PasswordViolation(PasswordViolation.CONTAINS_IDENTITY,
                    "Password must not contain your email or username"));
        }
        return out;
    }

    static int characterClasses(String password) {
        boolean lower = false;
        boolean upper = false;
        boolean digit = false;
        boolean other = false;
        for (int i = 0; i < password.length(); i++) {
            char c = password.charAt(i);
            if (Character.isLowerCase(c)) lower = true;
            else if (Character.isUpperCase(c)) upper = true;
            else if (Character.isDigit(c)) digit = true;
            else other = true;
        }
        return (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (other ? 1 : 0);
    }

    private static boolean containsIdentity(String lowerPassword, Collection<String> identity) {
        if (identity == null) return false;
        for (String value : identity) {
            if (value == null) continue;
            String v = value.strip().toLowerCase(Locale.ROOT);
            int at = v.indexOf('@');
            if (at > 0) v = v.substring(0, at);
            if (v.length() >= MIN_IDENTITY_LENGTH && lowerPassword.contains(v)) return true;
        }
        return false;
    }
}
