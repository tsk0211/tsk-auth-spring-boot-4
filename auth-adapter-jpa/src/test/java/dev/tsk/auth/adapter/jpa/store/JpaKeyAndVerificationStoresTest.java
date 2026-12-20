package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaApiKeyRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaEmailVerificationTokenRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaOAuth2ClientRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaSigningKeyRepository;
import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.model.SigningKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JpaKeyAndVerificationStoresTest extends AbstractJpaStoreTest {

    @Autowired JpaSigningKeyRepository signingKeyRepo;
    @Autowired JpaApiKeyRepository apiKeyRepo;
    @Autowired JpaOAuth2ClientRepository clientRepo;
    @Autowired JpaEmailVerificationTokenRepository verificationRepo;

    private JpaSigningKeyStore signingKeys;
    private JpaApiKeyStore apiKeys;
    private JpaOAuth2ClientStore clients;
    private JpaEmailVerificationStore verification;

    @BeforeEach
    void setUp() {
        signingKeys = new JpaSigningKeyStore(signingKeyRepo);
        apiKeys = new JpaApiKeyStore(apiKeyRepo);
        clients = new JpaOAuth2ClientStore(clientRepo);
        verification = new JpaEmailVerificationStore(verificationRepo);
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
    void signingKeyRotationLifecycle() {
        Instant t0 = Instant.parse("2025-01-01T00:00:00Z");
        signingKeys.save(key("k1", SigningKey.Type.ACCESS, SigningKey.Status.ACTIVE, t0));
        signingKeys.save(key("r1", SigningKey.Type.REFRESH, SigningKey.Status.ACTIVE, t0));
        sync();
        assertEquals("k1", signingKeys.findActiveByType(SigningKey.Type.ACCESS).orElseThrow().getKid());

        signingKeys.markRetiring("k1");
        sync();
        signingKeys.save(key("k2", SigningKey.Type.ACCESS, SigningKey.Status.ACTIVE, t0.plusSeconds(60)));
        sync();

        assertEquals("k2", signingKeys.findActiveByType(SigningKey.Type.ACCESS).orElseThrow().getKid());
        assertEquals(SigningKey.Status.RETIRING, signingKeys.findByKid("k1").orElseThrow().getStatus());
        assertEquals(List.of("k2", "k1"),
                signingKeys.findAllByType(SigningKey.Type.ACCESS).stream().map(SigningKey::getKid).toList());

        signingKeys.deleteByKid("k1");
        sync();
        assertTrue(signingKeys.findByKid("k1").isEmpty());
        assertTrue(signingKeys.findActiveByType(SigningKey.Type.COOKIE).isEmpty());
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
        apiKeys.save(apiKey("a1", "u1", "h1"));
        apiKeys.save(apiKey("a2", "u1", "h2"));
        apiKeys.save(apiKey("a3", "u2", "h3"));
        sync();

        ApiKey byHash = apiKeys.findByHashedKey("h1").orElseThrow();
        assertEquals("a1", byHash.getId());
        assertEquals(List.of("read", "write"), byHash.getScopes());
        assertNotNull(byHash.getCreatedAt());
        assertTrue(apiKeys.findByHashedKey("missing").isEmpty());
        assertEquals(2, apiKeys.findByUserId("u1").size());

        apiKeys.deleteById("a1");
        sync();
        assertTrue(apiKeys.findById("a1").isEmpty());
    }

    @Test
    void hashedKeyIsUnique() {
        apiKeys.save(apiKey("a1", "u1", "same"));
        em.flush();
        assertConstraintViolation(() -> {
            apiKeys.save(apiKey("a2", "u2", "same"));
            em.flush();
        });
    }

    @Test
    void touchLastUsedDoesNotUnrevokeAKey() {
        apiKeys.save(apiKey("a1", "u1", "h1"));
        sync();
        ApiKey loaded = apiKeys.findById("a1").orElseThrow();
        loaded.setRevoked(true);
        apiKeys.save(loaded);
        sync();

        Instant used = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        apiKeys.touchLastUsedAt("a1", used);
        sync();

        ApiKey after = apiKeys.findById("a1").orElseThrow();
        assertTrue(after.isRevoked());
        assertEquals(used, after.getLastUsedAt().truncatedTo(ChronoUnit.MILLIS));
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
        clients.save(client("c1", "client_1"));
        sync();
        assertTrue(clients.findByClientId("client_1").orElseThrow().isActive());

        clients.deactivate("client_1");
        sync();
        assertFalse(clients.findByClientId("client_1").orElseThrow().isActive());
        assertTrue(clients.findByClientId("nope").isEmpty());

        assertConstraintViolation(() -> {
            clients.save(client("c2", "client_1"));
            em.flush();
        });
    }

    // ── email verification tokens ─────────────────────────────────────────────

    private EmailVerificationToken token(String id, String userId, String tokenHash, Instant createdAt, Instant expiresAt) {
        EmailVerificationToken t = new EmailVerificationToken();
        t.setId(id);
        t.setUserId(userId);
        t.setEmail(userId + "@x.com");
        t.setTokenHash(tokenHash);
        t.setCreatedAt(createdAt);
        t.setExpiresAt(expiresAt);
        return t;
    }

    @Test
    void markUsedSucceedsExactlyOnce() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        verification.save(token("t1", "u1", "h1", now, now.plusSeconds(600)));
        sync();

        assertTrue(verification.markUsed("t1"));
        sync();
        assertFalse(verification.markUsed("t1"));
        assertFalse(verification.markUsed("missing"));
        assertTrue(verification.findByTokenHash("h1").orElseThrow().isConsumed());
    }

    @Test
    void incrementAttemptsReturnsTheNewCount() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        verification.save(token("t1", "u1", "h1", now, now.plusSeconds(600)));
        sync();
        assertEquals(1, verification.incrementAttempts("t1"));
        sync();
        assertEquals(2, verification.incrementAttempts("t1"));
        assertEquals(Integer.MAX_VALUE, verification.incrementAttempts("missing"));
    }

    @Test
    void activeLookupAndInvalidateForUser() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        verification.save(token("t1", "u1", "h1", now.minusSeconds(60), now.plusSeconds(600)));
        verification.save(token("t2", "u1", "h2", now, now.plusSeconds(600)));
        verification.save(token("t3", "u2", "h3", now, now.plusSeconds(600)));
        sync();

        assertEquals("t2", verification.findActiveByUserId("u1").orElseThrow().getId());   // newest unconsumed

        verification.invalidateForUser("u1");
        sync();
        assertTrue(verification.findActiveByUserId("u1").isEmpty());
        assertTrue(verification.findActiveByUserId("u2").isPresent());                     // other users untouched
    }

    @Test
    void deleteExpiredBeforeRemovesOnlyFullyExpiredTokens() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        verification.save(token("old", "u1", "h1", now.minusSeconds(7200), now.minusSeconds(3600)));
        verification.save(token("fresh", "u2", "h2", now, now.plusSeconds(600)));
        sync();

        assertEquals(1, verification.deleteExpiredBefore(now.minusSeconds(60)));
        sync();
        assertTrue(verification.findByTokenHash("h1").isEmpty());
        assertTrue(verification.findByTokenHash("h2").isPresent());
    }

    @Test
    void tokenHashIsUniqueButManyTokensMayHaveNone() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        verification.save(token("a", "u1", null, now, now.plusSeconds(600)));   // code-only tokens have no link hash
        verification.save(token("b", "u2", null, now, now.plusSeconds(600)));
        verification.save(token("c", "u3", "same", now, now.plusSeconds(600)));
        em.flush();
        assertConstraintViolation(() -> {
            verification.save(token("d", "u4", "same", now, now.plusSeconds(600)));
            em.flush();
        });
    }
}
