package dev.tsk.auth.subscription.enforce;

/** The enforcement mode in force now. The default reads the YAML value and, when allowed, an admin's runtime override. */
public interface EnforcementModeSource {

    EnforcementMode current();

    /** {@code null} clears the override, so the YAML value applies again. */
    void override(EnforcementMode mode, String actor);

    /** Whether admins may change the mode at runtime ({@code tsk.auth.subscription.enforcement.runtime-override}). */
    boolean overridable();
}
