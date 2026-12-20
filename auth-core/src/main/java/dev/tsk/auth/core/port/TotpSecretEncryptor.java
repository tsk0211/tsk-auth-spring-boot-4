package dev.tsk.auth.core.port;

/**
 * Port for encrypting/decrypting TOTP secrets before DB storage.
 *
 * Stores a raw base32 TOTP seed in plaintext is a security risk — a DB
 * breach would expose every user's authenticator seed permanently.
 *
 * Default implementation: AES-256-GCM wrapping via MasterSecretEncryptor.
 * Override by providing your own @Bean TotpSecretEncryptor.
 */
public interface TotpSecretEncryptor {

    /** Encrypt a raw base32 TOTP secret before writing to DB. */
    String encrypt(String rawBase32Secret);

    /** Decrypt a previously encrypted TOTP secret for verification. */
    String decrypt(String encryptedSecret);
}
