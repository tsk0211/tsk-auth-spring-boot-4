package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaSigningKey;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface JpaSigningKeyRepository extends JpaRepository<JpaSigningKey, String> {

    @Query("SELECT k FROM JpaSigningKey k WHERE k.keyType = :keyType AND k.status = 'ACTIVE'")
    Optional<JpaSigningKey> findActiveByKeyType(@Param("keyType") String keyType);

    @Query("SELECT k FROM JpaSigningKey k WHERE k.keyType = :keyType ORDER BY k.createdAt DESC")
    List<JpaSigningKey> findAllByKeyType(@Param("keyType") String keyType);

    @Modifying
    @Query("UPDATE JpaSigningKey k SET k.status = 'RETIRING' WHERE k.kid = :kid")
    void markRetiring(@Param("kid") String kid);
}
