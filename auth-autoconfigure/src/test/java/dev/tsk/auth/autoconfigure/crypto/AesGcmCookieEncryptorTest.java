package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.autoconfigure.InMemorySigningKeyStore;
import dev.tsk.auth.core.model.SigningKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesGcmCookieEncryptorTest {

    private KeyGenerationService keys;
    private AesGcmCookieEncryptor encryptor;

    @BeforeEach
    void setUp() {
        keys = new KeyGenerationService(new InMemorySigningKeyStore(),
                new MasterSecretEncryptor("0123456789abcdef0123456789abcdef".getBytes()));
        keys.initialize();
        encryptor = new AesGcmCookieEncryptor(keys);
    }

    @Test
    void aValueComesBackUnchangedAndIsTaggedWithTheKeyId() {
        String sealed = encryptor.encrypt("refresh-token-123");

        assertThat(sealed).startsWith(keys.activeKidFor(SigningKey.Type.COOKIE) + ".");
        assertThat(sealed).doesNotContain("refresh-token-123");
        assertThat(encryptor.decrypt(sealed)).isEqualTo("refresh-token-123");
    }

    @Test
    void theSameValueSealsDifferentlyEachTime() {
        assertThat(encryptor.encrypt("same")).isNotEqualTo(encryptor.encrypt("same"));
    }

    @Test
    void aCookieSealedWithARetiredKeyStillOpens() {
        String sealed = encryptor.encrypt("before-rotation");
        keys.rotate(SigningKey.Type.COOKIE);

        assertThat(encryptor.decrypt(sealed)).isEqualTo("before-rotation");
        assertThat(encryptor.encrypt("after")).doesNotStartWith(sealed.substring(0, sealed.indexOf('.')));
    }

    @Test
    void aMalformedCookieIsRefused() {
        assertThatThrownBy(() -> encryptor.decrypt(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> encryptor.decrypt("no-dot")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aTamperedCookieIsRefused() {
        String sealed = encryptor.encrypt("value");
        int dot = sealed.indexOf('.');
        byte[] body = Base64.getUrlDecoder().decode(sealed.substring(dot + 1));
        body[body.length - 1] ^= 1;
        String tampered = sealed.substring(0, dot + 1) + Base64.getUrlEncoder().withoutPadding().encodeToString(body);

        assertThatThrownBy(() -> encryptor.decrypt(tampered))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("tampered");
    }

    @Test
    void encryptionFailsClearlyWithoutAnActiveKey() {
        KeyGenerationService none = new KeyGenerationService(new InMemorySigningKeyStore(),
                new MasterSecretEncryptor("0123456789abcdef0123456789abcdef".getBytes()));
        assertThatThrownBy(() -> new AesGcmCookieEncryptor(none).encrypt("x")).isInstanceOf(RuntimeException.class);
    }
}
