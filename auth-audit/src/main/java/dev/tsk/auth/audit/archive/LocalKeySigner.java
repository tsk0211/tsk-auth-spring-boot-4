package dev.tsk.auth.audit.archive;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;

/**
 * Signs with a private key held in memory. The key comes from a file or from a secret store that was read once, so this is
 * for development, and for keys fetched from a secret manager (see {@code AwsSecretSigner}). Where the platform offers signing
 * inside the vault (HashiCorp Vault Transit), prefer that: the key then never reaches this process at all.
 */
public final class LocalKeySigner implements AuditSigner {

    private final PrivateKey key;
    private final String keyId;
    private final String algorithm;

    public LocalKeySigner(PrivateKey key, String keyId) {
        this.key = key;
        this.keyId = keyId;
        this.algorithm = "RSA".equals(key.getAlgorithm()) ? "SHA256withRSA" : "SHA256withECDSA";
    }

    @Override public String keyId() { return keyId; }

    @Override public String algorithm() { return algorithm; }

    @Override
    public byte[] sign(byte[] data) {
        try {
            Signature s = Signature.getInstance(algorithm);
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("Could not sign the archive manifest: " + e.getMessage(), e);
        }
    }
}
