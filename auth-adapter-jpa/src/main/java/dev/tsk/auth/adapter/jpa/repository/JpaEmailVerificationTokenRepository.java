package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaEmailVerificationToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface JpaEmailVerificationTokenRepository extends JpaRepository<JpaEmailVerificationToken, String> {

    Optional<JpaEmailVerificationToken> findByTokenHash(String tokenHash);

    Optional<JpaEmailVerificationToken> findFirstByUserIdAndPurposeAndConsumedAtIsNullOrderByCreatedAtDesc(
            String userId, String purpose);

    /** Supersede every unconsumed token of the user (one active token per user and purpose). */
    @Modifying
    @Query("UPDATE JpaEmailVerificationToken t SET t.consumedAt = :now " +
           "WHERE t.userId = :userId AND t.purpose = :purpose AND t.consumedAt IS NULL")
    int invalidateForUser(@Param("userId") String userId, @Param("purpose") String purpose, @Param("now") Instant now);

    /** A single UPDATE — never read-modify-write, so parallel guesses each count. */
    @Modifying
    @Query("UPDATE JpaEmailVerificationToken t SET t.attempts = t.attempts + 1 WHERE t.id = :id")
    int incrementAttempts(@Param("id") String id);

    @Query("SELECT t.attempts FROM JpaEmailVerificationToken t WHERE t.id = :id")
    Optional<Integer> findAttempts(@Param("id") String id);

    /** The single-use gate: affects 1 row only for the one caller that finds it still unconsumed. */
    @Modifying
    @Query("UPDATE JpaEmailVerificationToken t SET t.consumedAt = :now WHERE t.id = :id AND t.consumedAt IS NULL")
    int markUsed(@Param("id") String id, @Param("now") Instant now);

    @Modifying
    @Query("DELETE FROM JpaEmailVerificationToken t WHERE t.expiresAt < :cutoff " +
           "AND (t.codeExpiresAt IS NULL OR t.codeExpiresAt < :cutoff)")
    int deleteExpiredBefore(@Param("cutoff") Instant cutoff);
}
