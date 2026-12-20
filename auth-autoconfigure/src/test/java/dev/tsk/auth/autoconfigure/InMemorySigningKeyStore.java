package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.SigningKeyStore;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Map-backed key store so a test context can start without a database. */
public class InMemorySigningKeyStore implements SigningKeyStore {

    private final Map<String, SigningKey> keys = new ConcurrentHashMap<>();

    @Override
    public SigningKey save(SigningKey key) {
        keys.put(key.getKid(), key);
        return key;
    }

    @Override
    public Optional<SigningKey> findActiveByType(String keyType) {
        return keys.values().stream()
                .filter(k -> keyType.equals(k.getKeyType()) && k.isActive())
                .findFirst();
    }

    @Override
    public List<SigningKey> findAllByType(String keyType) {
        return keys.values().stream().filter(k -> keyType.equals(k.getKeyType())).toList();
    }

    @Override
    public Optional<SigningKey> findByKid(String kid) {
        return Optional.ofNullable(keys.get(kid));
    }

    @Override
    public void markRetiring(String kid) {
        findByKid(kid).ifPresent(k -> k.setStatus(SigningKey.Status.RETIRING));
    }

    @Override
    public void deleteByKid(String kid) {
        keys.remove(kid);
    }
}
