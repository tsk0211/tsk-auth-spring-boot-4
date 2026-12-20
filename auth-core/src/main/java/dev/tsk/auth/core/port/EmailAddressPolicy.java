package dev.tsk.auth.core.port;

/**
 * Decides whether an email address may be used to create an account. Applied wherever an account is created, whether
 * from the sign-up form or through a provider's sign-in, so the two cannot disagree.
 */
@FunctionalInterface
public interface EmailAddressPolicy {

    /** True when an account may be created with this address. */
    boolean permits(String email);
}
