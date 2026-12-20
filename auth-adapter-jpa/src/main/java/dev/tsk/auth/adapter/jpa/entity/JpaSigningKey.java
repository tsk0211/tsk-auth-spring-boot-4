package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "auth_signing_keys", indexes = {
        @Index(name = "idx_ask_type_status", columnList = "key_type,status")
})
public class JpaSigningKey {

    @Id
    @Column(name = "kid", length = 32, updatable = false, nullable = false)
    private String kid;

    @Column(name = "key_type", length = 10, nullable = false)
    private String keyType;

    @Column(name = "status", length = 10, nullable = false)
    private String status;

    @Column(name = "algorithm", length = 10, nullable = false)
    private String algorithm;

    @Column(name = "encrypted_key_material", nullable = false, columnDefinition = "TEXT")
    private String encryptedKeyMaterial;

    @Column(name = "public_key_pem", columnDefinition = "TEXT")
    private String publicKeyPem;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at")
    private Instant expiresAt;

    @PrePersist
    void onCreate() {
        if (this.createdAt == null) this.createdAt = Instant.now();
    }

    public String  getKid()                         { return kid; }
    public void    setKid(String kid)               { this.kid = kid; }

    public String  getKeyType()                     { return keyType; }
    public void    setKeyType(String keyType)        { this.keyType = keyType; }

    public String  getStatus()                      { return status; }
    public void    setStatus(String status)         { this.status = status; }

    public String  getAlgorithm()                   { return algorithm; }
    public void    setAlgorithm(String algorithm)   { this.algorithm = algorithm; }

    public String  getEncryptedKeyMaterial()                    { return encryptedKeyMaterial; }
    public void    setEncryptedKeyMaterial(String k)            { this.encryptedKeyMaterial = k; }

    public String  getPublicKeyPem()                            { return publicKeyPem; }
    public void    setPublicKeyPem(String p)                    { this.publicKeyPem = p; }

    public Instant getCreatedAt()                               { return createdAt; }
    public void    setCreatedAt(Instant t)                      { this.createdAt = t; }

    public Instant getExpiresAt()                               { return expiresAt; }
    public void    setExpiresAt(Instant t)                      { this.expiresAt = t; }
}
