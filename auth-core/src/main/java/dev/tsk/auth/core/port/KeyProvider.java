package dev.tsk.auth.core.port;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;
import javax.crypto.SecretKey;

/**
 * Port for resolving cryptographic keys by kid and type.
 * Implemented by KeyGenerationService in auth-autoconfigure.
 * Depended upon by JwtTokenService in auth-token — breaks the circular dependency
 * that would exist if auth-token imported auth-autoconfigure directly.
 */
public interface KeyProvider {

    /** Active kid for the given key type (ACCESS, REFRESH, COOKIE). */
    String activeKidFor(String keyType);

    /** RSA private key for a given kid — used for signing. */
    PrivateKey privateKeyFor(String kid);

    /** RSA public key for a given kid — used for verification + JWKS. */
    PublicKey publicKeyFor(String kid);

    /** AES secret key for a given kid — used for cookie encryption. */
    SecretKey aesKeyFor(String kid);

    /** All public keys for a type (ACTIVE + RETIRING) — used by JWKS endpoint. */
    Map<String, PublicKey> allPublicKeysFor(String keyType);

    /**
     * Returns the key type (ACCESS / REFRESH / COOKIE) that owns the given kid,
     * or null if the kid is unknown. Used by JwtTokenService to reject tokens where
     * the kid belongs to the wrong key type (token-type confusion prevention).
     */
    String keyTypeFor(String kid);
}
