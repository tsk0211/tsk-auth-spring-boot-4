package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaApiKey;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface JpaApiKeyRepository extends JpaRepository<JpaApiKey, String> {

    Optional<JpaApiKey> findByHashedKey(String hashedKey);

    List<JpaApiKey> findByUserId(String userId);

    /**
     * BUG-10 fix: update only lastUsedAt — never touch revoked, scopes, or any other field.
     * A full read-modify-write on the ApiKey row risks overwriting a concurrent revoke().
     */
    @Modifying
    @Query("UPDATE JpaApiKey k SET k.lastUsedAt = :lastUsedAt WHERE k.id = :id")
    void updateLastUsedAt(@Param("id") String id, @Param("lastUsedAt") Instant lastUsedAt);
}
