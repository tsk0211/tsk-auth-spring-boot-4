package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * One external identity (a Google account, a GitHub account, a company OIDC login) attached to a user. A user can
 * have any number of these, alongside a password: signing in with either reaches the same account.
 *
 * <p>{@code (provider, providerId)} is globally unique: an external account can belong to one user only.
 *
 * @param provider   the registration id of the provider ({@code google}, {@code github}, ...)
 * @param providerId the provider's own id for the person
 */
public record LinkedIdentity(String userId, String provider, String providerId, Instant linkedAt) {

    /**
     * The name the password counts under when listing how a user can sign in. It is never stored as a row: whether
     * someone has a password is a fact about their credential, and a copy here could only drift from it.
     */
    public static final String PASSWORD = "password";
}
