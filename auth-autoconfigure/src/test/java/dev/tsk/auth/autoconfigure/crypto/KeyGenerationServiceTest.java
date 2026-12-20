package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.autoconfigure.InMemorySigningKeyStore;
import dev.tsk.auth.core.model.SigningKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyGenerationServiceTest {

    private static final MasterSecretEncryptor ENCRYPTOR =
            new MasterSecretEncryptor("0123456789abcdef0123456789abcdef".getBytes());

    private InMemorySigningKeyStore store;
    private KeyGenerationService service;

    @BeforeEach
    void setUp() {
        store = new InMemorySigningKeyStore();
        service = new KeyGenerationService(store, ENCRYPTOR);
    }

    @Test
    void firstStartCreatesOneActiveKeyOfEachType() {
        service.initialize();

        for (String type : new String[]{SigningKey.Type.ACCESS, SigningKey.Type.REFRESH, SigningKey.Type.COOKIE}) {
            String kid = service.activeKidFor(type);
            assertThat(kid).isNotNull();
            assertThat(service.keyTypeFor(kid)).isEqualTo(type);
            assertThat(store.findAllByType(type)).hasSize(1);
        }
        String access = service.activeKidFor(SigningKey.Type.ACCESS);
        assertThat(service.privateKeyFor(access)).isNotNull();
        assertThat(service.publicKeyFor(access)).isNotNull();
        assertThat(service.aesKeyFor(service.activeKidFor(SigningKey.Type.COOKIE)).getAlgorithm()).isEqualTo("AES");
    }

    @Test
    void aRestartLoadsTheStoredKeysInsteadOfMakingNewOnes() {
        service.initialize();
        String access = service.activeKidFor(SigningKey.Type.ACCESS);
        String cookie = service.activeKidFor(SigningKey.Type.COOKIE);

        KeyGenerationService restarted = new KeyGenerationService(store, ENCRYPTOR);
        restarted.initialize();

        assertThat(restarted.activeKidFor(SigningKey.Type.ACCESS)).isEqualTo(access);
        assertThat(restarted.publicKeyFor(access)).isEqualTo(service.publicKeyFor(access));
        assertThat(restarted.aesKeyFor(cookie).getEncoded()).isEqualTo(service.aesKeyFor(cookie).getEncoded());
        assertThat(store.findAllByType(SigningKey.Type.ACCESS)).hasSize(1);
    }

    @Test
    void rotationRetiresTheOldKeyAndKeepsItForValidation() {
        service.initialize();
        String old = service.activeKidFor(SigningKey.Type.ACCESS);

        String fresh = service.rotate(SigningKey.Type.ACCESS);

        assertThat(fresh).isNotEqualTo(old);
        assertThat(service.activeKidFor(SigningKey.Type.ACCESS)).isEqualTo(fresh);
        assertThat(store.findByKid(old)).get().extracting(SigningKey::isRetiring).isEqualTo(true);
        assertThat(service.allPublicKeysFor(SigningKey.Type.ACCESS)).containsOnlyKeys(old, fresh);
    }

    @Test
    void rotatingTheCookieKeyMakesAnAesKey() {
        service.initialize();
        String fresh = service.rotate(SigningKey.Type.COOKIE);

        assertThat(store.findByKid(fresh)).get().extracting(SigningKey::getAlgorithm)
                .isEqualTo(SigningKey.Algorithm.AES256);
        assertThat(service.aesKeyFor(fresh)).isNotNull();
    }

    @Test
    void aKeyAddedByAnotherInstanceIsFoundByItsId() {
        service.initialize();
        KeyGenerationService other = new KeyGenerationService(store, ENCRYPTOR);
        other.initialize();
        String rotatedElsewhere = other.rotate(SigningKey.Type.REFRESH);

        assertThat(service.keyTypeFor(rotatedElsewhere)).isEqualTo(SigningKey.Type.REFRESH);
        assertThat(service.privateKeyFor(rotatedElsewhere)).isEqualTo(other.privateKeyFor(rotatedElsewhere));
        assertThat(service.keyTypeFor("unknown-kid")).isNull();
    }

    @Test
    void unknownKeysFailClearly() {
        service.initialize();
        assertThatThrownBy(() -> service.privateKeyFor("missing")).hasMessageContaining("No key found");
        assertThatThrownBy(() -> service.aesKeyFor("missing")).hasMessageContaining("No AES key found");
    }

    @Test
    void aStoredKeyWithABrokenPublicKeyIsLeftOutOfTheKeySet() {
        service.initialize();
        SigningKey broken = new SigningKey();
        broken.setKid("broken");
        broken.setKeyType(SigningKey.Type.ACCESS);
        broken.setStatus(SigningKey.Status.RETIRING);
        broken.setAlgorithm(SigningKey.Algorithm.RS256);
        broken.setPublicKeyPem("not a key");
        store.save(broken);

        assertThat(service.allPublicKeysFor(SigningKey.Type.ACCESS))
                .containsOnlyKeys(service.activeKidFor(SigningKey.Type.ACCESS));
    }

    @Test
    void aKeyThatCannotBeOpenedOnStartupIsSkipped() {
        service.initialize();
        SigningKey broken = new SigningKey();
        broken.setKid("unreadable");
        broken.setKeyType(SigningKey.Type.ACCESS);
        broken.setStatus(SigningKey.Status.RETIRING);
        broken.setAlgorithm(SigningKey.Algorithm.RS256);
        broken.setEncryptedKeyMaterial("garbage");
        store.save(broken);

        KeyGenerationService restarted = new KeyGenerationService(store, ENCRYPTOR);
        restarted.initialize();

        assertThat(restarted.activeKidFor(SigningKey.Type.ACCESS)).isEqualTo(service.activeKidFor(SigningKey.Type.ACCESS));
    }

    @Test
    void whenTwoInstancesStartTogetherTheLoserUsesTheWinnersKey() {
        KeyGenerationService winner = new KeyGenerationService(store, ENCRYPTOR);
        winner.initialize();
        String winningKid = winner.activeKidFor(SigningKey.Type.ACCESS);

        AtomicBoolean firstSave = new AtomicBoolean(true);
        InMemorySigningKeyStore racing = new InMemorySigningKeyStore() {
            private boolean seenEmpty = false;
            @Override
            public java.util.List<SigningKey> findAllByType(String keyType) {
                if (!seenEmpty && SigningKey.Type.ACCESS.equals(keyType)) {
                    seenEmpty = true;
                    return java.util.List.of();
                }
                return store.findAllByType(keyType);
            }
            @Override
            public SigningKey save(SigningKey key) {
                if (firstSave.getAndSet(false)) throw new DataIntegrityViolationException("duplicate");
                return store.save(key);
            }
            @Override
            public java.util.Optional<SigningKey> findByKid(String kid) {
                return store.findByKid(kid);
            }
        };

        KeyGenerationService loser = new KeyGenerationService(racing, ENCRYPTOR);
        loser.initialize();

        assertThat(loser.activeKidFor(SigningKey.Type.ACCESS)).isEqualTo(winningKid);
    }

    @Test
    void raceRecoveryWithNoActiveKeyFails() {
        InMemorySigningKeyStore empty = new InMemorySigningKeyStore() {
            @Override
            public SigningKey save(SigningKey key) {
                throw new DataIntegrityViolationException("duplicate");
            }
        };
        KeyGenerationService loser = new KeyGenerationService(empty, ENCRYPTOR);

        assertThatThrownBy(loser::initialize).hasMessageContaining("No active key found");
    }
}
