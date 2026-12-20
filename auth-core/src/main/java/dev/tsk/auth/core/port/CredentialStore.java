package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.UserCredential;

import java.util.Optional;

/**
 * Port for credential storage (password hashes, PIN hashes, the account's backup codes). Second-factor
 * secrets (TOTP and the rest) are {@code Factor} records in {@link FactorStore}, not here.
 * Kept separate from UserStore so credentials can be managed independently
 * and rotated without touching the user record.
 */
public interface CredentialStore {

    Optional<UserCredential> findByUserId(String userId);

    /**
     * Looks up a pending password-reset credential by the SHA-256 hex hash of the raw token.
     * Used by {@code POST /auth/reset-password} to validate the token without scanning all rows.
     * Returns empty if no matching hash exists or if the token was already cleared.
     */
    Optional<UserCredential> findByResetTokenHash(String tokenHash);

    UserCredential save(UserCredential credential);

    /**
     * Takes a pending password-reset token so it can be redeemed exactly once: clears the token (hash, expiry, used
     * flag) on the row that holds {@code tokenHash}, but only while the token is still there, not marked used and
     * not expired at {@code now}.
     *
     * Adapters MUST implement this as one atomic conditional update, not read-then-save: two requests carrying the
     * same reset link at the same moment must not both succeed.
     *
     * The default below is a non-atomic fallback for custom stores that have not implemented it yet; it is correct
     * for a single instance under no concurrency and nothing more.
     *
     * @return true if this call took the token; false if it was unknown, already used, expired, or taken by a
     *         concurrent call
     */
    default boolean consumeResetToken(String tokenHash, java.time.Instant now) {
        Optional<UserCredential> found = findByResetTokenHash(tokenHash);
        if (found.isEmpty()) return false;
        UserCredential credential = found.get();
        if (credential.isResetTokenUsed() || credential.getResetTokenExpiresAt() == null
                || !now.isBefore(credential.getResetTokenExpiresAt())) {
            return false;
        }
        credential.clearResetToken();
        save(credential);
        return true;
    }

    /**
     * Records {@code step} (an RFC 6238 30-second step index) as the last accepted TOTP step for the
     * user, <b>only if it is strictly newer than the one already stored</b> — the compare-and-set
     * behind TOTP replay protection.
     *
     * Adapters MUST implement this as a single atomic conditional update, not read-then-save: two
     * parallel requests presenting the same code must not both succeed, and the call must not touch
     * any other credential field (a whole-row save could overwrite a concurrent password change).
     *
     * The default below is a non-atomic fallback for custom stores that have not implemented it yet;
     * it is correct for a single instance under no concurrency and nothing more.
     *
     * @return true if this call advanced the step (the code is fresh); false if the stored step was
     *         already {@code >= step} (a replay) or the user has no credential row
     * @deprecated nothing calls this any more: TOTP secrets and their replay step live on a {@code Factor}
     *             ({@link FactorStore#advanceCounter}). Kept so stores that override it still compile; a
     *             secret left here from before factors existed is moved into a factor the first time the
     *             user is seen.
     */
    @Deprecated
    default boolean advanceLastUsedTotpStep(String userId, long step) {
        Optional<UserCredential> found = findByUserId(userId);
        if (found.isEmpty()) return false;
        UserCredential credential = found.get();
        Long last = credential.getLastUsedTotpStep();
        if (last != null && step <= last) return false;
        credential.setLastUsedTotpStep(step);
        save(credential);
        return true;
    }

    void deleteByUserId(String userId);
}
