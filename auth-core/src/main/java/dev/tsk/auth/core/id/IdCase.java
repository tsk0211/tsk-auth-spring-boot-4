package dev.tsk.auth.core.id;

/**
 * Letter case of the random part of an id. Persistent ids that travel between systems use
 * {@link #UPPER}; short-lived ones use {@link #LOWER}; {@link #MIXED} is the annotation default
 * for application-defined ids (case-sensitive, so avoid it on case-insensitive collations).
 */
public enum IdCase {

    MIXED("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
    UPPER("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    LOWER("0123456789abcdefghijklmnopqrstuvwxyz");

    private final String alphabet;

    IdCase(String alphabet) {
        this.alphabet = alphabet;
    }

    public String alphabet() {
        return alphabet;
    }

    public int size() {
        return alphabet.length();
    }
}
