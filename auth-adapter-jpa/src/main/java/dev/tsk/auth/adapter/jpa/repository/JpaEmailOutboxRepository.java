package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaEmailOutboxEntry;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

/**
 * Every state change is one conditional UPDATE, so concurrent workers on several instances never both win the same
 * row: a claim only succeeds while the row is still due, and later changes only while the worker's lease is the
 * one stored.
 */
public interface JpaEmailOutboxRepository extends JpaRepository<JpaEmailOutboxEntry, String> {

    @Query("SELECT e.id FROM JpaEmailOutboxEntry e WHERE (e.status = 'PENDING' AND e.nextAttemptAt <= :now) "
            + "OR (e.status = 'SENDING' AND e.leaseUntil <= :now) "
            + "ORDER BY CASE WHEN e.status = 'SENDING' THEN e.leaseUntil ELSE e.nextAttemptAt END, e.createdAt")
    List<String> findDueIds(@Param("now") Instant now, Pageable page);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.status = 'SENDING', e.leaseUntil = :lease, e.updatedAt = :now "
            + "WHERE e.id = :id AND ((e.status = 'PENDING' AND e.nextAttemptAt <= :now) "
            + "OR (e.status = 'SENDING' AND e.leaseUntil <= :now))")
    int claim(@Param("id") String id, @Param("now") Instant now, @Param("lease") Instant lease);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.status = 'SENT', e.payload = null, e.leaseUntil = null, e.updatedAt = :now "
            + "WHERE e.id = :id AND e.status = 'SENDING' AND e.leaseUntil = :lease")
    int markSent(@Param("id") String id, @Param("lease") Instant lease, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.status = 'PENDING', e.attempts = :attempts, e.nextAttemptAt = :next, "
            + "e.lastError = :error, e.leaseUntil = null, e.updatedAt = :now "
            + "WHERE e.id = :id AND e.status = 'SENDING' AND e.leaseUntil = :lease")
    int markRetry(@Param("id") String id, @Param("lease") Instant lease, @Param("attempts") int attempts,
                  @Param("next") Instant next, @Param("error") String error, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.status = 'DEAD', e.attempts = :attempts, e.lastError = :error, "
            + "e.leaseUntil = null, e.updatedAt = :now WHERE e.id = :id AND e.status = 'SENDING' AND e.leaseUntil = :lease")
    int markDead(@Param("id") String id, @Param("lease") Instant lease, @Param("attempts") int attempts,
                 @Param("error") String error, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.bounceType = :type, e.bounceReason = :reason, e.updatedAt = :now WHERE e.id = :id")
    int recordBounce(@Param("id") String id, @Param("type") String type, @Param("reason") String reason, @Param("now") Instant now);

    /** A hard bounce stops a message that has not gone out yet. */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.status = 'DEAD', e.lastError = :error, e.leaseUntil = null, e.updatedAt = :now "
            + "WHERE e.id = :id AND e.status IN ('PENDING', 'SENDING')")
    int stopUnsent(@Param("id") String id, @Param("error") String error, @Param("now") Instant now);

    @Query("SELECT e FROM JpaEmailOutboxEntry e WHERE e.status = 'DEAD' ORDER BY e.updatedAt DESC")
    List<JpaEmailOutboxEntry> findDead(Pageable page);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE JpaEmailOutboxEntry e SET e.status = 'PENDING', e.attempts = 0, e.nextAttemptAt = :now, e.updatedAt = :now "
            + "WHERE e.id = :id AND e.status = 'DEAD' AND e.payload IS NOT NULL")
    int requeue(@Param("id") String id, @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("DELETE FROM JpaEmailOutboxEntry e WHERE e.status IN ('SENT', 'DEAD') AND e.updatedAt < :cutoff")
    int purgeFinishedBefore(@Param("cutoff") Instant cutoff);

    @Query("SELECT COUNT(e) FROM JpaEmailOutboxEntry e WHERE e.status IN ('PENDING', 'SENDING')")
    long countWaiting();
}
