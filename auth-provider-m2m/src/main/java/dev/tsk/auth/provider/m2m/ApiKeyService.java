package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.ApiKeyStore;
import dev.tsk.auth.core.port.SubscriptionPort;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Manages API key lifecycle — creation, validation, revocation.
 *
 * Key format: tsk_ak_<32-char base62>
 * - "tsk_ak_" prefix: lets the filter identify API keys without a DB lookup
 * - 32-char random tail: ~191 bits of entropy
 *
 * Storage: SHA-256 hash only. Raw key returned once at creation, never stored.
 *
 * Validation is fast (SHA-256 hash lookup) — suitable for per-request auth
 * unlike BCrypt which would add 300ms per request.
 */
public class ApiKeyService {

    private static final String PREFIX = "tsk_ak_";
    private static final String CHARS  =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /** Used when neither a subscription plan nor configuration says otherwise. */
    public static final int DEFAULT_MAX_ACTIVE_KEYS = 10;

    private final ApiKeyStore store;
    private final SubscriptionPort subscriptionPort;   // null = no subscription module: use the default
    private final int defaultMaxActiveKeys;
    private final SecureRandom random = new SecureRandom();
    private final dev.tsk.auth.core.id.IdAssigner ids;

    public ApiKeyService(ApiKeyStore store) {
        this(store, null, DEFAULT_MAX_ACTIVE_KEYS);
    }

    /**
     * @param subscriptionPort     when present, the user's plan decides the limit ({@code maxApiKeys}, 0 =
     *                             unlimited); when absent, or when the plan has no opinion, the default applies
     * @param defaultMaxActiveKeys the fallback limit; 0 = unlimited
     */
    public ApiKeyService(ApiKeyStore store, SubscriptionPort subscriptionPort, int defaultMaxActiveKeys) {
        this(store, subscriptionPort, defaultMaxActiveKeys, dev.tsk.auth.core.id.IdAssigner.withDefaults());
    }

    public ApiKeyService(ApiKeyStore store, SubscriptionPort subscriptionPort, int defaultMaxActiveKeys,
                         dev.tsk.auth.core.id.IdAssigner ids) {
        this.ids = ids;
        this.store = store;
        this.subscriptionPort = subscriptionPort;
        this.defaultMaxActiveKeys = Math.max(0, defaultMaxActiveKeys);
    }

    /** The user's limit on active (not revoked, not expired) keys; 0 = unlimited. */
    public int maxActiveKeysFor(String userId) {
        if (subscriptionPort != null) {
            java.util.OptionalInt fromPlan = subscriptionPort.maxApiKeys(userId);
            if (fromPlan.isPresent()) return Math.max(0, fromPlan.getAsInt());
        }
        return defaultMaxActiveKeys;
    }

    private long activeKeyCount(String userId) {
        return store.findByUserId(userId).stream().filter(ApiKey::isValid).count();
    }

    public record CreationResult(String rawKey, ApiKey record) {}

    /**
     * Creates a new API key for a user.
     *
     * @param userId   owner
     * @param name     label shown in UI
     * @param scopes   null = unrestricted
     * @param validity null = never expires
     * @throws ApiKeyLimitExceededException if the user already holds the maximum number of active keys
     */
    public CreationResult create(String userId, String name, List<String> scopes, Duration validity) {
        int limit = maxActiveKeysFor(userId);
        if (limit > 0 && activeKeyCount(userId) >= limit) {
            throw new ApiKeyLimitExceededException(limit);
        }
        String rawKey = generateRawKey();
        String hash   = sha256(rawKey);

        ApiKey key = new ApiKey();
        // The stores take the id as given (JPA's is an assigned @Id with no generator, so a null id
        // cannot be saved at all) — creation is where it must be set.
        ids.assign(key);
        key.setUserId(userId);
        key.setName(name);
        key.setDisplayPrefix(rawKey.substring(0, Math.min(rawKey.length(), 16)));
        key.setHashedKey(hash);
        key.setScopes(scopes);
        key.setExpiresAt(validity != null ? Instant.now().plus(validity) : null);
        key.setCreatedAt(Instant.now());
        key.setRevoked(false);

        ApiKey saved = store.create(key);

        // Two creates racing past the check above could both succeed. Re-count after saving: whoever finds
        // the user over the limit takes their own key back, so the limit holds without a lock.
        if (limit > 0 && activeKeyCount(userId) > limit) {
            store.deleteById(saved.getId());
            throw new ApiKeyLimitExceededException(limit);
        }
        return new CreationResult(rawKey, saved);
    }

    /**
     * Validates a raw API key. Updates lastUsedAt on success.
     * Returns empty if the key doesn't exist, is revoked, or expired.
     *
     * BUG-10 fix: the old pattern was read→mutate lastUsedAt→save(wholeObject).
     * A concurrent revoke() call could set revoked=true in DB between our read and
     * our save, and our save would overwrite revoked back to false (silently unrevoke).
     *
     * Fix: use a targeted UPDATE that only touches the lastUsedAt column.
     * We still return the in-memory ApiKey object (with the fresh lastUsedAt) for the
     * caller (ApiKeyAuthFilter) to read scopes from — we just don't save the full object.
     */
    public Optional<ApiKey> validate(String rawKey) {
        if (rawKey == null || !rawKey.startsWith(PREFIX)) return Optional.empty();

        String hash = sha256(rawKey);
        return store.findByHashedKey(hash)
                .filter(ApiKey::isValid)
                .map(key -> {
                    Instant now = Instant.now();
                    store.touchLastUsedAt(key.getId(), now);
                    key.setLastUsedAt(now);  // update the in-memory view only
                    return key;
                });
    }

    public List<ApiKey> listForUser(String userId) {
        return store.findByUserId(userId);
    }

    public void revoke(String keyId, String requestingUserId) {
        store.findById(keyId).ifPresent(key -> {
            if (!key.getUserId().equals(requestingUserId)) {
                throw new SecurityException("Cannot revoke a key that belongs to another user");
            }
            key.setRevoked(true);
            store.save(key);
        });
    }

    private String generateRawKey() {
        StringBuilder sb = new StringBuilder(PREFIX);
        for (int i = 0; i < 32; i++) {
            sb.append(CHARS.charAt(random.nextInt(CHARS.length())));
        }
        return sb.toString();
    }

    static String sha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
