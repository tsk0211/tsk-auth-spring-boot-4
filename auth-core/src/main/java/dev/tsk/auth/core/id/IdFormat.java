package dev.tsk.auth.core.id;

/** Shape check for ids made by {@link TskIdGenerator}: prefix, alphabet and length. */
public final class IdFormat {

    private IdFormat() {}

    public static boolean matches(IdSpec spec, String id) {
        if (id == null || id.length() != spec.totalLength() || !id.startsWith(spec.prefix())) {
            return false;
        }
        String alphabet = spec.letters().alphabet();
        for (int i = spec.prefix().length(); i < id.length(); i++) {
            if (alphabet.indexOf(id.charAt(i)) < 0) return false;
        }
        return true;
    }
}
