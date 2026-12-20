package dev.tsk.auth.core.authz.abac;

/**
 * A single ABAC restriction evaluated against actor/resource {@link Attributes}. Implementations
 * must be pure and side-effect-free — the engine may evaluate a condition speculatively or more
 * than once.
 */
@FunctionalInterface
public interface Condition {

    boolean test(Attributes actor, Attributes resource);
}
