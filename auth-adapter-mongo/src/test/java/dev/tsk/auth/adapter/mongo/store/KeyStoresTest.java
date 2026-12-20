package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.model.SigningKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class KeyStoresTest extends AbstractMongoStoreTest {

    private MongoSigningKeyStore signingKeys;
    private MongoApiKeyStore apiKeys;
    private MongoOAuth2ClientStore clients;

    @BeforeEach
    void setUp() {
        signingKeys = new MongoSigningKeyStore(mongo);
        apiKeys = new MongoApiKeyStore(mongo);
        clients = new MongoOAuth2ClientStore(mongo);
    }

    // ── signing keys ──────────────────────────────────────────────────────────

    private SigningKey key(String kid, String type, String status, Instant createdAt) {
        SigningKey k = new SigningKey();
        k.setKid(kid);
        k.setKeyType(type);
        k.setStatus(status);
        k.setAlgorithm(SigningKey.Algorithm.RS256);
        k.setEncryptedKeyMaterial("enc-" + kid);
        k.setPublicKeyPem("pem-" + kid);
        k.setCreatedAt(createdAt);
        return k;
    }

    @Test
    void signingKeyLifecycle() {
        Instant t0 = Instant.parse("2025-01-01T00:00:00Z");
        signingKeys.save(key("k1", SigningKey.Type.ACCESS, SigningKey.Status.ACTIVE, t0));
        signingKeys.save(key("r1", SigningKey.Type.REFRESH, SigningKey.Status.ACTIVE, t0));

        assertEquals("k1", signingKeys.findActiveByType(SigningKey.Type.ACCESS).orElseThrow().getKid());

        // rotation: retire k1, add k2
        signingKeys.markRetiring("k1");
        signingKeys.save(key("k2", SigningKey.Type.ACCESS, SigningKey.Status.ACTIVE, t0.plusSeconds(60)));

        assertEquals("k2", signingKeys.findActiveByType(SigningKey.Type.ACCESS).orElseThrow().getKid());
        assertEquals(SigningKey.Status.RETIRING, signingKeys.findByKid("k1").orElseThrow().getStatus());
        // newest first
        assertEquals(List.of("k2", "k1"),
                signingKeys.findAllByType(SigningKey.Type.ACCESS).stream().map(SigningKey::getKid).toList());
        assertEquals("pem-k2", signingKeys.findByKid("k2").orElseThrow().getPublicKeyPem());

        signingKeys.deleteByKid("k1");
        assertTrue(signingKeys.findByKid("k1").isEmpty());
        assertTrue(signingKeys.findActiveByType(SigningKey.Type.COOKIE).isEmpty());
    }

    @Test
    void signingKeyWithoutCreatedAtIsStamped() {
        SigningKey saved = signingKeys.save(key("k1", SigningKey.Type.ACCESS, SigningKey.Status.ACTIVE, null));
        assertNotNull(saved.getCreatedAt());
    }

    // ── API keys ──────────────────────────────────────────────────────────────

    private ApiKey apiKey(String id, String userId, String hash) {
        ApiKey k = new ApiKey();
        k.setId(id);
        k.setUserId(userId);
        k.setName("ci");
        k.setDisplayPrefix("tsk_ak_ab");
        k.setHashedKey(hash);
        k.setScopes(List.of("read", "write"));
        return k;
    }

    @Test
    void apiKeyRoundTripAndLookups() {
        ApiKey saved = apiKeys.save(apiKey("a1", "u1", "h1"));
        assertNotNull(saved.getCreatedAt());

        ApiKey byHash = apiKeys.findByHashedKey("h1").orElseThrow();
        assertEquals("a1", byHash.getId());
        assertEquals(List.of("read", "write"), byHash.getScopes());
        assertTrue(apiKeys.findByHashedKey("missing").isEmpty());

        apiKeys.save(apiKey("a2", "u1", "h2"));
        apiKeys.save(apiKey("a3", "u2", "h3"));
        assertEquals(2, apiKeys.findByUserId("u1").size());

        apiKeys.deleteById("a1");
        assertTrue(apiKeys.findById("a1").isEmpty());
    }

    @Test
    void hashedKeyIsUnique() {
        apiKeys.save(apiKey("a1", "u1", "same"));
        assertThrows(DuplicateKeyException.class, () -> apiKeys.save(apiKey("a2", "u2", "same")));
    }

    @Test
    void touchLastUsedDoesNotUnrevokeAKey() {
        // BUG-10 regression: a targeted lastUsedAt update must never write `revoked` back.
        apiKeys.save(apiKey("a1", "u1", "h1"));
        ApiKey loaded = apiKeys.findById("a1").orElseThrow();
        loaded.setRevoked(true);
        apiKeys.save(loaded);

        Instant used = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        apiKeys.touchLastUsedAt("a1", used);

        ApiKey after = apiKeys.findById("a1").orElseThrow();
        assertTrue(after.isRevoked());
        assertEquals(used, after.getLastUsedAt());
    }

    @Test
    void resavingAnApiKeyKeepsItsCreatedAt() {
        ApiKey first = apiKeys.save(apiKey("a1", "u1", "h1"));
        ApiKey loaded = apiKeys.findById("a1").orElseThrow();
        loaded.setRevoked(true);
        loaded.setCreatedAt(null);
        ApiKey resaved = apiKeys.save(loaded);
        assertEquals(first.getCreatedAt(), resaved.getCreatedAt());
    }

    // ── OAuth2 clients ────────────────────────────────────────────────────────

    private OAuth2Client client(String id, String clientId) {
        OAuth2Client c = new OAuth2Client();
        c.setId(id);
        c.setClientId(clientId);
        c.setHashedSecret("hs");
        c.setName("svc");
        c.setScopes(List.of("a"));
        c.setActive(true);
        return c;
    }

    @Test
    void clientRoundTripDeactivateAndUniqueClientId() {
        OAuth2Client saved = clients.save(client("c1", "client_1"));
        assertNotNull(saved.getCreatedAt());

        assertTrue(clients.findByClientId("client_1").orElseThrow().isActive());
        clients.deactivate("client_1");
        assertFalse(clients.findByClientId("client_1").orElseThrow().isActive());
        assertTrue(clients.findByClientId("nope").isEmpty());

        assertThrows(DuplicateKeyException.class, () -> clients.save(client("c2", "client_1")));
    }
}
