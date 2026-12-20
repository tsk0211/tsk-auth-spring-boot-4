package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.SigningKey;

import java.util.List;
import java.util.Optional;

/**
 * Port for persisting and loading cryptographic signing keys.
 * All key material stored here is encrypted with the master secret.
 */
public interface SigningKeyStore {

    /** Persist a new key (insert or update). */
    SigningKey save(SigningKey key);

    /** Find the single ACTIVE key of a given type. */
    Optional<SigningKey> findActiveByType(String keyType);

    /** Find ALL keys of a given type (ACTIVE + RETIRING) — needed for validation. */
    List<SigningKey> findAllByType(String keyType);

    /** Find by kid — used during token validation to resolve the right key. */
    Optional<SigningKey> findByKid(String kid);

    /** Mark a key as RETIRING — called when rotating. */
    void markRetiring(String kid);

    /** Delete a key — called after its retirement window expires. */
    void deleteByKid(String kid);
}
