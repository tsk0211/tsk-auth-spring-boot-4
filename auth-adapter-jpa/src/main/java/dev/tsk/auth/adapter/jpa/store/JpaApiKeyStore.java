package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaApiKey;
import dev.tsk.auth.adapter.jpa.repository.JpaApiKeyRepository;
import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.ApiKeyStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

public class JpaApiKeyStore implements ApiKeyStore {

    private final JpaApiKeyRepository repo;

    public JpaApiKeyStore(JpaApiKeyRepository repo) {
        this.repo = repo;
    }

    @Override
    public ApiKey save(ApiKey key) {
        return toDomain(repo.save(toEntity(key)));
    }

    @Override
    @Transactional
    public ApiKey create(ApiKey key) {
        JpaApiKey entity = toEntity(key);
        if (entity.getId() != null && repo.existsById(entity.getId())) {
            throw new IllegalStateException("A API key with id " + entity.getId() + " already exists");
        }
        return toDomain(repo.save(entity));
    }

    @Override
    public Optional<ApiKey> findByHashedKey(String hashedKey) {
        return repo.findByHashedKey(hashedKey).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<ApiKey> findByUserId(String userId) {
        return repo.findByUserId(userId).stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<ApiKey> findById(String id) {
        return repo.findById(id).map(this::toDomain);
    }

    @Override
    @Transactional
    public void deleteById(String id) {
        repo.deleteById(id);
    }

    @Override
    @Transactional
    public void touchLastUsedAt(String id, Instant lastUsedAt) {
        repo.updateLastUsedAt(id, lastUsedAt);
    }

    private ApiKey toDomain(JpaApiKey e) {
        ApiKey k = new ApiKey();
        k.setId(e.getId());
        k.setUserId(e.getUserId());
        k.setName(e.getName());
        k.setDisplayPrefix(e.getDisplayPrefix());
        k.setHashedKey(e.getHashedKey());
        k.setScopes(e.getScopes());
        k.setExpiresAt(e.getExpiresAt());
        k.setLastUsedAt(e.getLastUsedAt());
        k.setCreatedAt(e.getCreatedAt());
        k.setRevoked(e.isRevoked());
        return k;
    }

    private JpaApiKey toEntity(ApiKey k) {
        JpaApiKey e = new JpaApiKey();
        if (k.getId() != null) e.setId(k.getId());
        e.setUserId(k.getUserId());
        e.setName(k.getName());
        e.setDisplayPrefix(k.getDisplayPrefix());
        e.setHashedKey(k.getHashedKey());
        e.setScopes(k.getScopes());
        e.setExpiresAt(k.getExpiresAt());
        e.setLastUsedAt(k.getLastUsedAt());
        e.setRevoked(k.isRevoked());
        return e;
    }
}
