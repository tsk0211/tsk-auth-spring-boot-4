package dev.tsk.auth.core.user;

import dev.tsk.auth.core.model.BaseUser;

import java.util.List;

/**
 * Picks the application's user class out of the user classes a persistence adapter knows about. Shared by the JPA and
 * Mongo adapters so both behave the same.
 *
 * <ol>
 *   <li>{@code tsk.auth.user.type} is set: that class (given as the full class name, or the simple name).</li>
 *   <li>Exactly one class besides tsk-auth's default: that one. The developer only had to write it.</li>
 *   <li>None besides the default: the default.</li>
 *   <li>Several: startup fails, naming them, because guessing which one is "the" user would be wrong.</li>
 * </ol>
 */
public final class UserTypes {

    /** The property that names the user class when auto-detection cannot choose. */
    public static final String PROPERTY = "tsk.auth.user.type";

    private UserTypes() {}

    /**
     * @param candidates  every concrete user class the adapter knows about
     * @param defaultType tsk-auth's own class for this adapter
     * @param configured  the value of {@link #PROPERTY}, or null/blank
     */
    public static Class<? extends BaseUser> choose(List<Class<? extends BaseUser>> candidates,
                                                   Class<? extends BaseUser> defaultType, String configured) {
        if (configured != null && !configured.isBlank()) {
            String wanted = configured.trim();
            return candidates.stream()
                    .filter(c -> c.getName().equals(wanted) || c.getSimpleName().equals(wanted))
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException("[tsk-auth] " + PROPERTY + "=" + wanted
                            + " does not match any user class known to the persistence layer. Known: " + names(candidates) + "."));
        }
        List<Class<? extends BaseUser>> custom = candidates.stream().filter(c -> !c.equals(defaultType)).toList();
        if (custom.isEmpty()) return defaultType;
        if (custom.size() == 1) return custom.get(0);
        throw new IllegalStateException("[tsk-auth] More than one class extends the user base class: " + names(custom)
                + ". Set " + PROPERTY + " to the one tsk-auth should use for accounts.");
    }

    private static String names(List<Class<? extends BaseUser>> classes) {
        return classes.isEmpty() ? "none" : String.join(", ", classes.stream().map(Class::getName).toList());
    }
}
