package dev.tsk.auth.audit.archive;

import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.model.SecretsManagerException;

import java.security.PrivateKey;
import java.util.function.Supplier;

/**
 * Signs with a private key that lives in AWS Secrets Manager. The key is fetched for the moment of signing, held in memory only,
 * and dropped again (an archive is signed once a month); the application's role needs {@code secretsmanager:GetSecretValue} on
 * that one secret and nothing else, and CloudTrail records every read. Where the key can instead stay inside the vault, prefer
 * that (HashiCorp Vault Transit here; AWS KMS signing is the same idea and is added the same way).
 *
 * <p>The secret holds the PKCS#8 PEM of an EC P-256 (or RSA) private key.
 */
public final class AwsSecretSigner implements AuditSigner {

    private final Supplier<String> secret;
    private final String keyId;

    public AwsSecretSigner(SecretsManagerClient client, String secretId, String keyId) {
        this.secret = () -> {
            try {
                return client.getSecretValue(b -> b.secretId(secretId)).secretString();
            } catch (SecretsManagerException e) {
                throw new ArchiveException("Could not read the signing key from AWS Secrets Manager: " + e.getMessage(), e);
            }
        };
        this.keyId = keyId;
    }

    /** For tests and other secret stores: the PEM comes from {@code secret}. */
    public AwsSecretSigner(Supplier<String> secret, String keyId) {
        this.secret = secret;
        this.keyId = keyId;
    }

    @Override public String keyId() { return keyId; }

    @Override
    public String algorithm() {
        return load().getAlgorithm().equals("RSA") ? "SHA256withRSA" : "SHA256withECDSA";
    }

    @Override
    public byte[] sign(byte[] data) {
        return new LocalKeySigner(load(), keyId).sign(data);
    }

    private PrivateKey load() {
        String pem = secret.get();
        if (pem == null || pem.isBlank()) throw new ArchiveException("The signing key secret is empty");
        return PemKeys.privateKey(pem);
    }

}
