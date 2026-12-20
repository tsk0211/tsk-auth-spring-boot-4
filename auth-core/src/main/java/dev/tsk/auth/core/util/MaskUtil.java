package dev.tsk.auth.core.util;

/** Shared helpers for masking sensitive values before they reach a log line. */
public final class MaskUtil {

    private MaskUtil() {}

    /** Masks all but the first 1–2 chars of the local part of an email.
     *  Ported verbatim from ForgotPasswordController's former private helper —
     *  keep behavior identical, this is a pure relocation. */
    public static String maskEmail(String email) {
        if (email == null || !email.contains("@")) return "****";
        String[] parts = email.split("@", 2);
        String prefix = parts[0].length() <= 2 ? parts[0].charAt(0) + "*****"
                                                : parts[0].substring(0, 2) + "*****";
        return prefix + "@" + parts[1];
    }

    /** Generic masker for opaque identifiers (user ids, session ids, resource ids)
     *  you want partially visible in logs for correlation without full exposure. */
    public static String maskId(String value) {
        if (value == null || value.isBlank()) return "(none)";
        if (value.length() <= 8) return "****";
        return value.substring(0, 4) + "..." + value.substring(value.length() - 2);
    }

    /** For anything more sensitive than an id (tokens, codes, secrets) — never
     *  partially reveal, just confirm presence/absence. */
    public static String maskSecret(String value) {
        return (value == null || value.isBlank()) ? "(none)" : "****";
    }
}
