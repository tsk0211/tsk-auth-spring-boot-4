package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * Represents a cryptographic key stored in the database.
 *
 * Types:
 *   ACCESS  — RSA/EC key pair for signing access tokens
 *   REFRESH — RSA/EC key pair for signing refresh tokens
 *   COOKIE  — AES-256 key for encrypting the refresh cookie
 *
 * kid is auto-derived from key fingerprint — SHA-256(publicKeyBytes)[0..16] for RSA/EC,
 * SHA-256(aesKeyBytes)[0..8] for AES.  Never manually configured.
 */
public class SigningKey {

    public static final class Type {
        public static final String ACCESS  = "ACCESS";
        public static final String REFRESH = "REFRESH";
        public static final String COOKIE  = "COOKIE";
        private Type() {}
    }

    public static final class Status {
        public static final String ACTIVE   = "ACTIVE";
        public static final String RETIRING = "RETIRING";
        private Status() {}
    }

    public static final class Algorithm {
        public static final String RS256   = "RS256";
        public static final String ES256   = "ES256";
        public static final String AES256  = "AES256";
        private Algorithm() {}
    }

    private String kid;
    private String keyType;
    private String status;
    private String algorithm;

    /** AES-GCM encrypted with master secret. Never exposed in plaintext outside KeyGenerationService. */
    private String encryptedKeyMaterial;

    /** Plain RSA/EC public key PEM. Null for COOKIE type. Published in JWKS. */
    private String publicKeyPem;

    private Instant createdAt;
    private Instant expiresAt;

    public SigningKey() {}

    public String getKid()                  { return kid; }
    public void   setKid(String kid)        { this.kid = kid; }

    public String getKeyType()              { return keyType; }
    public void   setKeyType(String t)      { this.keyType = t; }

    public String getStatus()              { return status; }
    public void   setStatus(String s)      { this.status = s; }

    public String getAlgorithm()           { return algorithm; }
    public void   setAlgorithm(String a)   { this.algorithm = a; }

    public String getEncryptedKeyMaterial()          { return encryptedKeyMaterial; }
    public void   setEncryptedKeyMaterial(String k)  { this.encryptedKeyMaterial = k; }

    public String getPublicKeyPem()                  { return publicKeyPem; }
    public void   setPublicKeyPem(String p)          { this.publicKeyPem = p; }

    public Instant getCreatedAt()                    { return createdAt; }
    public void    setCreatedAt(Instant t)           { this.createdAt = t; }

    public Instant getExpiresAt()                    { return expiresAt; }
    public void    setExpiresAt(Instant t)           { this.expiresAt = t; }

    public boolean isActive()   { return Status.ACTIVE.equals(status); }
    public boolean isRetiring() { return Status.RETIRING.equals(status); }
}
