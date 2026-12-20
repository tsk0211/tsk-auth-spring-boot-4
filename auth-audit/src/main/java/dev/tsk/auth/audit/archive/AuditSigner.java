package dev.tsk.auth.audit.archive;

/**
 * Signs the manifest of a monthly archive. The private key belongs somewhere the application cannot copy it from (a vault);
 * implementations either fetch it into memory for the moment of signing, or, better, have the vault sign and never release it.
 * Whoever verifies an archive needs only the matching public key.
 */
public interface AuditSigner {

    /** Names the key in the manifest and the register, so the right public key is found when keys are rotated. */
    String keyId();

    /** {@code SHA256withECDSA} (P-256, supported by every vault) or {@code SHA256withRSA}. */
    String algorithm();

    /** The signature over exactly these bytes. */
    byte[] sign(byte[] data);
}
