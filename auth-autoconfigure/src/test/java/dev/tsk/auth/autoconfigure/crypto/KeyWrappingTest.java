package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.SigningKeyStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A wrapped signing key is bound to its own id and type: moving the blob to another row must not give that row a key that
 * works, and keys wrapped before this binding existed must keep working and be converted once.
 */
class KeyWrappingTest {

    private static final byte[] MASTER = "0123456789abcdef0123456789abcdef".getBytes();

    private MasterSecretEncryptor encryptor;

    @BeforeEach
    void setUp() {
        encryptor = new MasterSecretEncryptor(MASTER);
    }

    // ── the encryptor ─────────────────────────────────────────────────────────

    @Test
    void aBlobOpensOnlyForTheContextItWasWrappedFor() {
        byte[] key = "very secret key bytes".getBytes();
        String blob = encryptor.encrypt(key, "tsk-auth/signing-key/v2|KID-A|ACCESS");

        assertThat(encryptor.decrypt(blob, "tsk-auth/signing-key/v2|KID-A|ACCESS")).isEqualTo(key);
        assertThatThrownBy(() -> encryptor.decrypt(blob, "tsk-auth/signing-key/v2|KID-B|ACCESS")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> encryptor.decrypt(blob, "tsk-auth/signing-key/v2|KID-A|REFRESH")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> encryptor.decrypt(blob, null)).isInstanceOf(IllegalStateException.class);
        assertThat(encryptor.isContextBound(blob)).isTrue();
    }

    @Test
    void aBlobWrappedTheOldWayStillOpensAndIsReportedAsOld() {
        byte[] key = "older key".getBytes();
        String legacy = encryptor.encrypt(key);

        assertThat(encryptor.isContextBound(legacy)).isFalse();
        assertThat(encryptor.decrypt(legacy, "tsk-auth/signing-key/v2|KID-A|ACCESS")).isEqualTo(key);
        assertThat(encryptor.decrypt(legacy)).isEqualTo(key);
    }

    @Test
    void aWrongMasterSecretStillFailsClearly() {
        String blob = encryptor.encrypt("k".getBytes(), "ctx");
        MasterSecretEncryptor other = new MasterSecretEncryptor("ffffffffffffffffffffffffffffffff".getBytes());

        assertThatThrownBy(() -> other.decrypt(blob, "ctx")).isInstanceOf(IllegalStateException.class).hasMessageContaining("master secret");
    }

    // ── the service ───────────────────────────────────────────────────────────

    /** A key store in memory. */
    private static final class MemoryKeys implements SigningKeyStore {
        final Map<String, SigningKey> byKid = new LinkedHashMap<>();
        int saves;
        @Override public SigningKey save(SigningKey key) { saves++; byKid.put(key.getKid(), key); return key; }
        @Override public Optional<SigningKey> findActiveByType(String type) {
            return byKid.values().stream().filter(k -> k.getKeyType().equals(type) && SigningKey.Status.ACTIVE.equals(k.getStatus())).findFirst();
        }
        @Override public List<SigningKey> findAllByType(String type) {
            return new ArrayList<>(byKid.values().stream().filter(k -> k.getKeyType().equals(type)).toList());
        }
        @Override public Optional<SigningKey> findByKid(String kid) { return Optional.ofNullable(byKid.get(kid)); }
        @Override public void markRetiring(String kid) { byKid.get(kid).setStatus(SigningKey.Status.RETIRING); }
        @Override public void deleteByKid(String kid) { byKid.remove(kid); }
    }

    @Test
    void newKeysAreStoredBoundAndUsable_andABlobMovedToAnotherRowIsRefused() {
        MemoryKeys store = new MemoryKeys();
        KeyGenerationService first = new KeyGenerationService(store, encryptor);
        first.initialize();
        SigningKey access = store.findActiveByType(SigningKey.Type.ACCESS).orElseThrow();
        SigningKey refresh = store.findActiveByType(SigningKey.Type.REFRESH).orElseThrow();
        assertThat(access.getEncryptedKeyMaterial()).startsWith("v2.");

        // a restart: nothing cached, everything read back through the store
        KeyGenerationService restarted = new KeyGenerationService(store, encryptor);
        assertThat(restarted.privateKeyFor(access.getKid())).isNotNull();

        // a database writer copies the ACCESS key's blob onto the REFRESH row
        refresh.setEncryptedKeyMaterial(access.getEncryptedKeyMaterial());
        KeyGenerationService attacked = new KeyGenerationService(store, encryptor);
        assertThatThrownBy(() -> attacked.privateKeyFor(refresh.getKid())).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aKeyWrappedTheOldWayWorksAndIsConvertedOnce() {
        MemoryKeys store = new MemoryKeys();
        new KeyGenerationService(store, encryptor).initialize();
        SigningKey access = store.findActiveByType(SigningKey.Type.ACCESS).orElseThrow();
        byte[] raw = encryptor.decrypt(access.getEncryptedKeyMaterial(), KeyGenerationService.wrapContext(access.getKid(), access.getKeyType()));
        access.setEncryptedKeyMaterial(encryptor.encrypt(raw));          // as an older version stored it
        int savesBefore = store.saves;

        KeyGenerationService restarted = new KeyGenerationService(store, encryptor);
        assertThat(restarted.privateKeyFor(access.getKid())).isNotNull();   // still works
        assertThat(access.getEncryptedKeyMaterial()).startsWith("v2.");     // and has been converted
        assertThat(store.saves).isEqualTo(savesBefore + 1);

        new KeyGenerationService(store, encryptor).privateKeyFor(access.getKid());
        assertThat(store.saves).isEqualTo(savesBefore + 1);                // converted once, not on every start
    }
}
