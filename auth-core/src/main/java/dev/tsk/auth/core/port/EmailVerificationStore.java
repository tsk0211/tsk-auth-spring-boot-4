package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.EmailVerificationToken;

import java.time.Instant;
import java.util.Optional;

/**
 * Port for email-verification tokens. Implemented by auth-adapter-jpa and auth-adapter-mongo.
 *
 * The two mutating calls that guard security properties are written as single atomic operations
 * (not read-modify-write) so concurrent requests cannot beat them:
 * {@link #markUsed} is what makes a token single-use, {@link #incrementAttempts} what makes the
 * wrong-code limit hold.
 */
public interface EmailVerificationStore {

    /** Inserts (new id) or replaces a token. */
    EmailVerificationToken save(EmailVerificationToken token);

    /**
     * Inserts a brand-new record whose id was just generated. Unlike {@link #save}, which updates when
     * the id exists, this must fail rather than overwrite an existing record. The default falls back
     * to {@code save} so custom stores keep working; the JPA and Mongo adapters override it.
     */
    default EmailVerificationToken create(EmailVerificationToken token) {
        return save(token);
    }


    /** Looks a token up by the SHA-256 hash of its link token — any status; callers check expiry/consumption. */
    Optional<EmailVerificationToken> findByTokenHash(String tokenHash);

    /**
     * The newest token for the user that is not consumed. May be past its expiry — the caller decides
     * whether that is "expired" or "none". Empty if the user has no unconsumed token.
     */
    Optional<EmailVerificationToken> findActiveByUserId(String userId);

    /** Marks every unconsumed token of the user consumed — called before issuing a new one (one active token per user). */
    void invalidateForUser(String userId);

    /** Atomically adds one to the attempt counter and returns the new value. */
    int incrementAttempts(String id);

    /**
     * Atomically marks the token consumed.
     *
     * @return true only for the single call that actually consumed it; false if it was already
     *         consumed (or does not exist). A caller that gets false must treat the token as invalid.
     */
    boolean markUsed(String id);

    /** Deletes tokens whose every expiry is before {@code cutoff}. @return rows removed. */
    int deleteExpiredBefore(Instant cutoff);
}
