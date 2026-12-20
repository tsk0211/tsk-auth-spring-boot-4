package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaFactor;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

public interface JpaFactorRepository extends JpaRepository<JpaFactor, String> {

    List<JpaFactor> findByUserIdOrderByCreatedAtAsc(String userId);

    @Modifying
    @Query("DELETE FROM JpaFactor f WHERE f.userId = :userId")
    void deleteByUserId(@Param("userId") String userId);

    /** Compare-and-set: only raises the counter, so of two parallel identical submissions one wins. */
    @Modifying
    @Query("UPDATE JpaFactor f SET f.counter = :value, f.lastUsedAt = :usedAt "
            + "WHERE f.id = :id AND (f.counter IS NULL OR f.counter < :value)")
    int advanceCounter(@Param("id") String id, @Param("value") long value, @Param("usedAt") Instant usedAt);

    @Modifying
    @Query("UPDATE JpaFactor f SET f.lastUsedAt = :usedAt WHERE f.id = :id")
    void touchLastUsedAt(@Param("id") String id, @Param("usedAt") Instant usedAt);
}
