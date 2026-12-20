package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.ApiKeyStore;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/** In-memory ApiKeyStore for tests, with a hook that runs on every save (to simulate a racing writer). */
class FakeApiKeyStore implements ApiKeyStore {

    final Map<String, ApiKey> keys = new LinkedHashMap<>();
    Consumer<ApiKey> onSave = k -> {};

    @Override
    public synchronized ApiKey save(ApiKey key) {
        if (key.getId() == null) throw new IllegalStateException("ids must be assigned before save (JPA requires it)");
        keys.put(key.getId(), key);
        onSave.accept(key);
        return key;
    }

    @Override public synchronized Optional<ApiKey> findByHashedKey(String hashedKey) {
        return keys.values().stream().filter(k -> hashedKey.equals(k.getHashedKey())).findFirst();
    }
    @Override public synchronized List<ApiKey> findByUserId(String userId) {
        return new ArrayList<>(keys.values().stream().filter(k -> userId.equals(k.getUserId())).toList());
    }
    @Override public synchronized Optional<ApiKey> findById(String id) { return Optional.ofNullable(keys.get(id)); }
    @Override public synchronized void deleteById(String id) { keys.remove(id); }
    @Override public synchronized void touchLastUsedAt(String id, Instant lastUsedAt) {
        ApiKey k = keys.get(id);
        if (k != null) k.setLastUsedAt(lastUsedAt);
    }

    /** Adds an already-active key for the user (as if created elsewhere). */
    ApiKey addActive(String id, String userId) {
        ApiKey k = new ApiKey();
        k.setId(id);
        k.setUserId(userId);
        k.setName("k-" + id);
        k.setHashedKey("hash-" + id);
        keys.put(id, k);
        return k;
    }
}
