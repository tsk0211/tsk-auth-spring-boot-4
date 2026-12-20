package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.LinkedIdentity;

import java.util.List;
import java.util.Optional;

/**
 * Port for the external identities attached to users (see {@link LinkedIdentity}). Kept apart from
 * {@link UserStore} so the user record keeps no provider columns: apps own their user table, and a user is not
 * limited to one provider.
 */
public interface IdentityStore {

    /** The user this external account belongs to, if it has been linked. */
    Optional<String> findUserId(String provider, String providerId);

    /** Every external identity of one user, oldest first. Empty for a user who only has a password. */
    List<LinkedIdentity> findByUserId(String userId);

    /**
     * Attaches an external account to a user. Linking the same account to the same user again changes nothing and
     * returns the existing link.
     *
     * Adapters MUST enforce {@code (provider, providerId)} uniqueness in the database, not by checking first: two
     * simultaneous first logins must not both succeed.
     *
     * @throws IdentityConflictException when the account is already linked to a <em>different</em> user
     */
    LinkedIdentity link(String userId, String provider, String providerId);

    /** Removes every identity of a user (the account is being deleted). */
    void deleteByUserId(String userId);

    /** The external account is already linked to another user. */
    class IdentityConflictException extends RuntimeException {
        public IdentityConflictException(String provider, String providerId) {
            super("External account " + provider + "/" + providerId + " is already linked to another user");
        }
    }
}
