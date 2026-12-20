package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaUserCredential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface JpaUserCredentialRepository extends JpaRepository<JpaUserCredential, String> {

    /**
     * Looks up a credential row by the SHA-256 hash of the raw reset token.
     * Used during {@code POST /auth/reset-password} to validate and consume the token.
     * The {@code reset_token_hash} column has a unique constraint — at most one row returned.
     */
    Optional<JpaUserCredential> findByResetTokenHash(String resetTokenHash);

    /**
     * TOTP replay gate: moves the last accepted step forward only if {@code step} is newer, in one
     * UPDATE that touches no other column. Affects 1 row for the single caller that wins the race,
     * 0 for a replay (or an unknown user).
     */
    @Modifying
    @Query("UPDATE JpaUserCredential c SET c.lastUsedTotpStep = :step " +
           "WHERE c.userId = :userId AND (c.lastUsedTotpStep IS NULL OR c.lastUsedTotpStep < :step)")
    int advanceLastUsedTotpStep(@Param("userId") String userId, @Param("step") long step);

    /**
     * Reset-link redemption: clears the token in one UPDATE that matches only while it is pending and unexpired.
     * Affects 1 row for the single caller that wins, 0 for a reused, expired or unknown token.
     */
    @Modifying
    @Query("UPDATE JpaUserCredential c SET c.resetTokenHash = NULL, c.resetTokenExpiresAt = NULL, c.resetTokenUsed = false " +
           "WHERE c.resetTokenHash = :hash AND c.resetTokenUsed = false AND c.resetTokenExpiresAt > :now")
    int consumeResetToken(@Param("hash") String tokenHash, @Param("now") java.time.Instant now);
}
