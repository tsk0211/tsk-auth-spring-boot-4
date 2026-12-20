package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document(collection = "auth_signing_keys")
public class MongoSigningKey {

    @Id
    private String kid;
    private String keyType;
    private String status;
    private String algorithm;
    private String encryptedKeyMaterial;
    private String publicKeyPem;
    private Instant createdAt;
    private Instant expiresAt;

    public String getKid() { return kid; }
    public void setKid(String kid) { this.kid = kid; }

    public String getKeyType() { return keyType; }
    public void setKeyType(String keyType) { this.keyType = keyType; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }

    public String getEncryptedKeyMaterial() { return encryptedKeyMaterial; }
    public void setEncryptedKeyMaterial(String encryptedKeyMaterial) { this.encryptedKeyMaterial = encryptedKeyMaterial; }

    public String getPublicKeyPem() { return publicKeyPem; }
    public void setPublicKeyPem(String publicKeyPem) { this.publicKeyPem = publicKeyPem; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
}
