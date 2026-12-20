package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.ApiKey;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ApiKeyStore {

    ApiKey save(ApiKey apiKey);

    /**
     * Inserts a brand-new record whose id was just generated. Unlike {@link #save}, which updates when
     * the id exists, this must fail rather than overwrite an existing record. The default falls back
     * to {@code save} so custom stores keep working; the JPA and Mongo adapters override it.
     */
    default ApiKey create(ApiKey apiKey) {
        return save(apiKey);
    }


    Optional<ApiKey> findByHashedKey(String hashedKey);

    List<ApiKey> findByUserId(String userId);

    Optional<ApiKey> findById(String id);

    void deleteById(String id);

    /**
     * Targeted update of lastUsedAt only.
     *
     * BUG-10 fix: the old pattern of read → mutate lastUsedAt → save entire object
     * had a race condition: a concurrent revoke() could set revoked=true in the DB,
     * but the validate() thread had already read revoked=false and would overwrite it,
     * silently un-revoking the key.  A targeted UPDATE touches only one column and
     * is safe under concurrency.
     */
    void touchLastUsedAt(String id, Instant lastUsedAt);
}
