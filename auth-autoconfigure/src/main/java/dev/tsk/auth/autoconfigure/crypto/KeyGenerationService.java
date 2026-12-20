package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.KeyProvider;
import dev.tsk.auth.core.port.SigningKeyStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;

import javax.crypto.SecretKey;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Auto-generates and caches RSA key pairs (ACCESS, REFRESH) and AES key (COOKIE)
 * on first startup. Subsequent instances load keys from DB — no DevOps key management needed.
 *
 * Key lifecycle:
 *   Startup  → check DB → generate if missing → encrypt with master secret → store
 *   Runtime  → cache loaded keys in memory (reload on cache miss by kid)
 *   Rotation → POST /admin/auth/keys/rotate → new key generated, old marked RETIRING
 */
public class KeyGenerationService implements KeyProvider {

    private static final Logger log = LoggerFactory.getLogger(KeyGenerationService.class);

    private final SigningKeyStore      keyStore;
    private final MasterSecretEncryptor encryptor;
    private final SigningKeyGenerator   generator;

    // kid → loaded private/AES key (in-memory cache, never serialized)
    private final Map<String, PrivateKey> privateKeyCache = new ConcurrentHashMap<>();
    private final Map<String, SecretKey>  aesKeyCache     = new ConcurrentHashMap<>();
    // kid → public key (for JWT validation + JWKS)
    private final Map<String, PublicKey>  publicKeyCache  = new ConcurrentHashMap<>();
    // type → active kid
    private final Map<String, String>     activeKidByType = new ConcurrentHashMap<>();
    // kid → key type (ACTIVE + RETIRING) — avoids DB hit on every RETIRING-key validation (M-3 fix)
    private final Map<String, String>     kidToType       = new ConcurrentHashMap<>();

    public KeyGenerationService(SigningKeyStore keyStore, MasterSecretEncryptor encryptor) {
        this.keyStore  = keyStore;
        this.encryptor = encryptor;
        this.generator = new SigningKeyGenerator(encryptor);
    }

    /**
     * Called at startup — ensures all 3 key types exist in DB, loads them into cache.
     */
    public void initialize() {
        ensureKeyExists(SigningKey.Type.ACCESS,  SigningKey.Algorithm.RS256);
        ensureKeyExists(SigningKey.Type.REFRESH, SigningKey.Algorithm.RS256);
        ensureKeyExists(SigningKey.Type.COOKIE,  SigningKey.Algorithm.AES256);
        log.info("[tsk-auth] Signing keys initialized. ACCESS kid={}, REFRESH kid={}, COOKIE kid={}",
                activeKidByType.get(SigningKey.Type.ACCESS),
                activeKidByType.get(SigningKey.Type.REFRESH),
                activeKidByType.get(SigningKey.Type.COOKIE));
    }

    // ── KeyProvider port implementation ──────────────────────────────────────────

    @Override
    public String activeKidFor(String keyType) {
        return activeKidByType.get(keyType);
    }

    @Override
    public PrivateKey privateKeyFor(String kid) {
        return privateKeyCache.computeIfAbsent(kid, this::loadPrivateKey);
    }

    @Override
    public PublicKey publicKeyFor(String kid) {
        return publicKeyCache.get(kid);
    }

    @Override
    public SecretKey aesKeyFor(String kid) {
        return aesKeyCache.computeIfAbsent(kid, this::loadAesKey);
    }

    /**
     * Returns the key type (ACCESS / REFRESH / COOKIE) for the given kid,
     * or null if the kid is unknown.
     *
     * M-3 fix: O(1) lookup via kidToType cache — RETIRING kids are pre-populated
     * at startup so this never hits the DB for normal validation traffic.
     * Falls back to DB only for kids generated after startup (hot rotation mid-flight).
     */
    @Override
    public String keyTypeFor(String kid) {
        String cached = kidToType.get(kid);
        if (cached != null) return cached;
        // Fallback for mid-flight rotation; cache the result for next call
        return keyStore.findByKid(kid).map(sk -> {
            kidToType.put(sk.getKid(), sk.getKeyType());
            return sk.getKeyType();
        }).orElse(null);
    }

    /** All ACTIVE + RETIRING RSA keys for a type — used by JWKS endpoint. */
    @Override
    public Map<String, PublicKey> allPublicKeysFor(String keyType) {
        Map<String, PublicKey> result = new HashMap<>();
        keyStore.findAllByType(keyType).forEach(sk -> {
            if (sk.getPublicKeyPem() != null) {
                try {
                    result.put(sk.getKid(), SigningKeyGenerator.decodePublicKey(sk.getPublicKeyPem()));
                } catch (Exception e) {
                    log.warn("[tsk-auth] Could not decode public key for kid={}", sk.getKid());
                }
            }
        });
        return result;
    }

    // ── Key rotation ──────────────────────────────────────────────────────────────

    /**
     * Rotate a key type: mark current ACTIVE as RETIRING, generate new ACTIVE.
     * Old tokens remain valid until they expire naturally (kid still in cache).
     */
    public String rotate(String keyType) {
        keyStore.findActiveByType(keyType).ifPresent(old -> {
            keyStore.markRetiring(old.getKid());
            log.info("[tsk-auth] Key kid={} marked RETIRING for type={}", old.getKid(), keyType);
        });
        String algorithm = SigningKey.Type.COOKIE.equals(keyType)
                ? SigningKey.Algorithm.AES256 : SigningKey.Algorithm.RS256;
        SigningKey newKey = generateAndStore(keyType, algorithm);
        log.info("[tsk-auth] Rotated {} key → new kid={}", keyType, newKey.getKid());
        return newKey.getKid();
    }

    // ── Private helpers ───────────────────────────────────────────────────────────

    private void ensureKeyExists(String keyType, String algorithm) {
        List<SigningKey> existing = keyStore.findAllByType(keyType);
        if (existing.isEmpty()) {
            SigningKey key = generateAndStore(keyType, algorithm);
            log.info("[tsk-auth] Generated new {} key kid={}", keyType, key.getKid());
        } else {
            // Load all into cache
            existing.forEach(sk -> {
                try {
                    loadIntoCache(sk);
                } catch (Exception e) {
                    log.warn("[tsk-auth] Could not load key kid={} into cache", sk.getKid(), e);
                }
            });
            // Set active kid
            existing.stream()
                    .filter(SigningKey::isActive)
                    .findFirst()
                    .ifPresent(sk -> activeKidByType.put(keyType, sk.getKid()));
        }
    }

    /**
     * H-4 fix: wrap keyStore.save() to tolerate multi-pod startup races.
     * If two pods start simultaneously before any key exists, both generate one and
     * both attempt to insert. The second pod's INSERT fails on the kid PK constraint.
     * We catch DataIntegrityViolationException and reload the winner's key from DB.
     */
    private SigningKey generateAndStore(String keyType, String algorithm) {
        SigningKeyGenerator.Generated made = SigningKey.Algorithm.AES256.equals(algorithm)
                ? generator.aes(keyType) : generator.rsa(keyType, algorithm);
        SigningKey sk = made.row();
        // Pre-load into cache
        if (made.aesKey() != null) {
            aesKeyCache.put(sk.getKid(), made.aesKey());
        } else {
            privateKeyCache.put(sk.getKid(), made.privateKey());
            publicKeyCache.put(sk.getKid(), made.publicKey());
        }
        try {
            SigningKey saved = keyStore.save(sk);
            loadIntoCache(saved);
            activeKidByType.put(keyType, saved.getKid());
            return saved;
        } catch (DataIntegrityViolationException race) {
            // Another pod saved first — load its key instead of crashing
            log.warn("[tsk-auth] Key generation race detected for type={}, reloading winner from DB", keyType);
            List<SigningKey> existing = keyStore.findAllByType(keyType);
            existing.forEach(this::loadIntoCache);
            return existing.stream()
                    .filter(SigningKey::isActive)
                    .peek(winner -> activeKidByType.put(keyType, winner.getKid()))
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException(
                            "[tsk-auth] No active key found for type=" + keyType + " after race recovery"));
        }
    }

    private void loadIntoCache(SigningKey sk) {
        // M-3: track kid → type for ALL loaded keys (ACTIVE + RETIRING)
        // so keyTypeFor() never needs to hit the DB for in-flight tokens during rotation
        kidToType.put(sk.getKid(), sk.getKeyType());

        if (SigningKey.Algorithm.AES256.equals(sk.getAlgorithm())) {
            aesKeyCache.computeIfAbsent(sk.getKid(), k -> loadAesKey(sk.getKid()));
        } else {
            privateKeyCache.computeIfAbsent(sk.getKid(), k -> loadPrivateKey(sk.getKid()));
            if (sk.getPublicKeyPem() != null) {
                publicKeyCache.computeIfAbsent(sk.getKid(),
                        k -> SigningKeyGenerator.decodePublicKey(sk.getPublicKeyPem()));
            }
        }
    }

    /** What a wrapped key is bound to: its id and its type, so the blob only opens as that key. */
    static String wrapContext(String kid, String keyType) {
        return "tsk-auth/signing-key/v2|" + kid + "|" + keyType;
    }

    /**
     * Opens a stored key. A key wrapped before keys were bound to their id (the older format) is opened as before and then
     * wrapped again in the new format, once, so the database converges without a manual step.
     */
    private byte[] unwrap(SigningKey sk) {
        byte[] keyBytes = encryptor.decrypt(sk.getEncryptedKeyMaterial(), wrapContext(sk.getKid(), sk.getKeyType()));
        if (!encryptor.isContextBound(sk.getEncryptedKeyMaterial())) {
            try {
                sk.setEncryptedKeyMaterial(encryptor.encrypt(keyBytes, wrapContext(sk.getKid(), sk.getKeyType())));
                keyStore.save(sk);
                log.info("[tsk-auth] Re-wrapped signing key kid={} in the context-bound format.", sk.getKid());
            } catch (RuntimeException e) {
                log.warn("[tsk-auth] Could not re-wrap signing key kid={} (it still works): {}", sk.getKid(), e.toString());
            }
        }
        return keyBytes;
    }

    private PrivateKey loadPrivateKey(String kid) {
        return keyStore.findByKid(kid)
                .map(sk -> {
                    byte[] keyBytes = unwrap(sk);
                    try {
                        return KeyFactory.getInstance("RSA")
                                .generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
                    } catch (Exception e) {
                        throw new IllegalStateException("Cannot decode private key for kid=" + kid, e);
                    }
                })
                .orElseThrow(() -> new IllegalStateException("No key found for kid=" + kid));
    }

    private SecretKey loadAesKey(String kid) {
        return keyStore.findByKid(kid)
                .map(sk -> {
                    byte[] keyBytes = unwrap(sk);
                    return (SecretKey) new javax.crypto.spec.SecretKeySpec(keyBytes, "AES");
                })
                .orElseThrow(() -> new IllegalStateException("No AES key found for kid=" + kid));
    }
}
