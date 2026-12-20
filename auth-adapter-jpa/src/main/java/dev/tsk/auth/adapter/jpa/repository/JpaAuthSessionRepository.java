package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaAuthSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

/*
 * NOTE: rotatedAt is set from a bound Instant, not the JPQL CURRENT_TIMESTAMP literal — Hibernate 6.x
 * types that literal as java.sql.Timestamp and rejects assigning it to an Instant attribute when the
 * repository is created ("Cannot assign expression of type 'java.sql.Timestamp' to target path
 * 's.rotatedAt' of type 'java.time.Instant'"). A bound parameter works on Hibernate 6 and 7 alike.
 */
public interface JpaAuthSessionRepository extends JpaRepository<JpaAuthSession, String> {

    /** All non-expired sessions for the user regardless of revoked status (for device list). */
    @Query("SELECT s FROM JpaAuthSession s WHERE s.userId = :userId AND s.expiresAt > :now ORDER BY s.createdAt DESC")
    List<JpaAuthSession> findAllActiveByUserId(@Param("userId") String userId, @Param("now") Instant now);

    /** Bulk revoke all non-revoked sessions — full logout. */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.revoked = true, s.rotatedAt = :now " +
           "WHERE s.userId = :userId AND s.revoked = false")
    void revokeAllByUserId(@Param("userId") String userId, @Param("now") Instant now);

    /** Bulk revoke all except the current session — "log out of other devices". */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.revoked = true, s.rotatedAt = :now " +
           "WHERE s.userId = :userId AND s.id <> :currentSessionId AND s.revoked = false")
    void revokeAllByUserIdExcept(@Param("userId") String userId, @Param("currentSessionId") String currentSessionId, @Param("now") Instant now);

    /** Targeted update of revokeById — avoids stale-write of a full read-modify-write cycle. */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.revoked = true, s.rotatedAt = :now " +
           "WHERE s.id = :id AND s.revoked = false")
    int revokeById(@Param("id") String id, @Param("now") Instant now);

    /** Targeted lastActiveAt update — called on every token refresh, never writes other fields. */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.lastActiveAt = :lastActiveAt WHERE s.id = :id")
    void updateLastActiveAt(@Param("id") String id, @Param("lastActiveAt") Instant lastActiveAt);

    /** Targeted geolocation update — called async after login, never writes other fields. */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.geolocationData = :geo WHERE s.id = :id")
    void updateGeolocation(@Param("id") String id, @Param("geo") String geolocationJson);

    /** Compare-and-set: moves the version up only while no newer token exists. 1 = accepted, 0 = already used. */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.refreshVersion = :next, s.refreshVersionAt = :now "
            + "WHERE s.id = :id AND s.refreshVersion <= :presented")
    int advanceRefreshVersion(@Param("id") String id, @Param("presented") long presented, @Param("next") long next,
                              @Param("now") Instant now);

    /**
     * 1 when the live session's version is {@code :next} and moved there at or after {@code :since}. An UPDATE rather
     * than a SELECT on purpose: every database evaluates an UPDATE against the newest committed row, while a SELECT
     * under REPEATABLE READ (MySQL's default) would see the snapshot from before the concurrent refresh committed.
     */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.lastActiveAt = :now WHERE s.id = :id AND s.revoked = false "
            + "AND s.refreshVersion = :next AND s.refreshVersionAt >= :since")
    int touchIfAdvancedSince(@Param("id") String id, @Param("next") long next, @Param("since") Instant since,
                             @Param("now") Instant now);

    /** What a refresh changes, on a session that is still live (a revoked one matches nothing). */
    @Modifying
    @Query("UPDATE JpaAuthSession s SET s.expiresAt = :expiresAt, s.refreshTtlMs = :ttl, s.rotatedAt = :now, s.lastActiveAt = :now "
            + "WHERE s.id = :id AND s.revoked = false")
    int recordRotation(@Param("id") String id, @Param("expiresAt") Instant expiresAt, @Param("ttl") long ttl, @Param("now") Instant now);
}
