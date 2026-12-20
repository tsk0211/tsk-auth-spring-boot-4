package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.core.port.TotpSecretEncryptor;

import java.nio.charset.StandardCharsets;

/**
 * TOTP secret encryptor backed by MasterSecretEncryptor (AES-256-GCM).
 *
 * The TOTP secret is a base32 ASCII string. We encrypt its UTF-8 bytes and
 * store the result as Base64(iv + ciphertext + gcmTag).
 *
 * Registered as a bean in AuthAutoConfiguration when MasterSecretEncryptor is present.
 */
public class MasterSecretTotpEncryptor implements TotpSecretEncryptor {

    private final MasterSecretEncryptor encryptor;

    public MasterSecretTotpEncryptor(MasterSecretEncryptor encryptor) {
        this.encryptor = encryptor;
    }

    @Override
    public String encrypt(String rawBase32Secret) {
        return encryptor.encrypt(rawBase32Secret.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public String decrypt(String encryptedSecret) {
        return new String(encryptor.decrypt(encryptedSecret), StandardCharsets.UTF_8);
    }
}
