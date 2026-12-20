package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.UserCredential;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CredentialAndSessionStoreTest extends AbstractMongoStoreTest {

    private MongoCredentialStore credentials;
    private MongoSessionStore sessions;

    @BeforeEach
    void setUp() {
        credentials = new MongoCredentialStore(mongo);
        sessions = new MongoSessionStore(mongo);
    }

    // ── credentials ───────────────────────────────────────────────────────────

    @Test
    void credentialRoundTripAndUpdatedAtIsStamped() {
        UserCredential c = new UserCredential("u1");
        c.setPasswordHash("pw");
        c.setPinHash("pin");
        c.setTotpSecret("enc-secret");
        c.setBackupCodesEncrypted("enc-codes");
        UserCredential saved = credentials.save(c);

        assertNotNull(saved.getUpdatedAt());
        UserCredential read = credentials.findByUserId("u1").orElseThrow();
        assertEquals("pw", read.getPasswordHash());
        assertEquals("pin", read.getPinHash());
        assertEquals("enc-secret", read.getTotpSecret());
        assertEquals("enc-codes", read.getBackupCodesEncrypted());
        assertFalse(read.isResetTokenUsed());
    }

    @Test
    void credentialResetTokenLookupAndClearing() {
        UserCredential c = new UserCredential("u1");
        c.setResetTokenHash("hash-1");
        c.setResetTokenExpiresAt(Instant.now().plus(Duration.ofMinutes(15)).truncatedTo(ChronoUnit.MILLIS));
        credentials.save(c);

        assertEquals("u1", credentials.findByResetTokenHash("hash-1").orElseThrow().getUserId());
        assertTrue(credentials.findByResetTokenHash("nope").isEmpty());
        assertTrue(credentials.findByResetTokenHash(null).isEmpty());

        UserCredential loaded = credentials.findByUserId("u1").orElseThrow();
        loaded.clearResetToken();
        credentials.save(loaded);
        assertTrue(credentials.findByResetTokenHash("hash-1").isEmpty());
    }

    @Test
    void resetTokenHashIsUniqueButManyCredentialsMayHaveNone() {
        // Credentials with no reset in flight must not collide on a missing value.
        credentials.save(new UserCredential("u1"));
        credentials.save(new UserCredential("u2"));

        UserCredential a = new UserCredential("u3");
        a.setResetTokenHash("same");
        credentials.save(a);
        UserCredential b = new UserCredential("u4");
        b.setResetTokenHash("same");
        assertThrows(DuplicateKeyException.class, () -> credentials.save(b));
    }

    // ── TOTP replay marker ────────────────────────────────────────────────────

    @Test
    void totpStepAdvancesOnlyWhenNewer() {
        credentials.save(new UserCredential("u1"));
        assertNull(credentials.findByUserId("u1").orElseThrow().getLastUsedTotpStep());

        assertTrue(credentials.advanceLastUsedTotpStep("u1", 100));
        assertFalse(credentials.advanceLastUsedTotpStep("u1", 100));   // same step = replay
        assertFalse(credentials.advanceLastUsedTotpStep("u1", 99));    // older = replay
        assertTrue(credentials.advanceLastUsedTotpStep("u1", 101));
        assertEquals(101L, credentials.findByUserId("u1").orElseThrow().getLastUsedTotpStep());
    }

    @Test
    void aResetTokenCanBeConsumedExactlyOnce_andNotAfterItExpires() {
        UserCredential c = new UserCredential("u1");
        c.setPasswordHash("hash");
        c.setResetTokenHash("reset-hash");
        c.setResetTokenExpiresAt(java.time.Instant.now().plusSeconds(600));
        credentials.save(c);

        assertTrue(credentials.consumeResetToken("reset-hash", java.time.Instant.now()));
        assertFalse(credentials.consumeResetToken("reset-hash", java.time.Instant.now()));
        UserCredential after = credentials.findByUserId("u1").orElseThrow();
        assertNull(after.getResetTokenHash());
        assertEquals("hash", after.getPasswordHash());

        UserCredential expired = credentials.findByUserId("u1").orElseThrow();
        expired.setResetTokenHash("old-hash");
        expired.setResetTokenExpiresAt(java.time.Instant.now().minusSeconds(1));
        credentials.save(expired);
        assertFalse(credentials.consumeResetToken("old-hash", java.time.Instant.now()));
    }

    @Test
    void totpAdvanceForUnknownUserIsFalseAndCreatesNothing() {
        assertFalse(credentials.advanceLastUsedTotpStep("nobody", 5));
        assertTrue(credentials.findByUserId("nobody").isEmpty());
    }

    @Test
    void totpAdvanceTouchesNoOtherField() {
        UserCredential c = new UserCredential("u1");
        c.setPasswordHash("hash");
        c.setPinHash("pin");
        credentials.save(c);

        credentials.advanceLastUsedTotpStep("u1", 7);

        UserCredential after = credentials.findByUserId("u1").orElseThrow();
        assertEquals("hash", after.getPasswordHash());
        assertEquals("pin", after.getPinHash());
        assertEquals(7L, after.getLastUsedTotpStep());
    }

    @Test
    void aStaleWholeDocumentSaveCannotMoveTheTotpStepBackwards() {
        credentials.save(new UserCredential("u1"));
        UserCredential staleCopy = credentials.findByUserId("u1").orElseThrow();   // step still null
        credentials.advanceLastUsedTotpStep("u1", 50);                              // a login advances it

        staleCopy.setPasswordHash("changed-concurrently");
        credentials.save(staleCopy);

        UserCredential after = credentials.findByUserId("u1").orElseThrow();
        assertEquals("changed-concurrently", after.getPasswordHash());
        assertEquals(50L, after.getLastUsedTotpStep());
        assertFalse(credentials.advanceLastUsedTotpStep("u1", 50));
    }

    @Test
    void parallelAdvancesOfTheSameStepHaveExactlyOneWinner() throws Exception {
        credentials.save(new UserCredential("u1"));
        int threads = 8;
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(threads);
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger wins = new java.util.concurrent.atomic.AtomicInteger();
        try {
            java.util.List<java.util.concurrent.Future<?>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    go.await();
                    if (credentials.advanceLastUsedTotpStep("u1", 42)) wins.incrementAndGet();
                    return null;
                }));
            }
            go.countDown();
            for (java.util.concurrent.Future<?> f : futures) f.get();
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, wins.get());
    }

    @Test
    void credentialDelete() {
        credentials.save(new UserCredential("u1"));
        credentials.deleteByUserId("u1");
        assertTrue(credentials.findByUserId("u1").isEmpty());
    }

    // ── sessions ──────────────────────────────────────────────────────────────

    private AuthSessionModel session(String id, String userId, Duration validFor) {
        AuthSessionModel s = new AuthSessionModel();
        s.setId(id);
        s.setUserId(userId);
        s.setExpiresAt(Instant.now().plus(validFor));
        s.setDeviceInfo("Chrome on Linux");
        s.setIpAddress("10.0.0.1");
        s.setRefreshTtlMs(1000L);
        return s;
    }

    @Test
    void createRefusesAnIdThatAlreadyExistsInsteadOfOverwriting() {
        sessions.create(session("s1", "u1", Duration.ofHours(1)));

        org.junit.jupiter.api.Assertions.assertThrows(org.springframework.dao.DuplicateKeyException.class,
                () -> sessions.create(session("s1", "someone-else", Duration.ofHours(1))));
        assertEquals("u1", sessions.findById("s1").orElseThrow().getUserId());
    }

    @Test
    void sessionRoundTripStampsCreatedAt() {
        AuthSessionModel saved = sessions.save(session("s1", "u1", Duration.ofHours(1)));
        assertNotNull(saved.getCreatedAt());

        AuthSessionModel read = sessions.findById("s1").orElseThrow();
        assertEquals("u1", read.getUserId());
        assertEquals("Chrome on Linux", read.getDeviceInfo());
        assertEquals(1000L, read.getRefreshTtlMs());
        assertFalse(read.isRevoked());
    }

    @Test
    void resavingASessionKeepsItsOriginalCreatedAt() {
        AuthSessionModel first = sessions.save(session("s1", "u1", Duration.ofHours(1)));
        AuthSessionModel again = session("s1", "u1", Duration.ofHours(2));
        again.setCreatedAt(Instant.now().plus(Duration.ofDays(1))); // callers' createdAt must not win over the stored one
        AuthSessionModel resaved = sessions.save(again);

        assertEquals(first.getCreatedAt(), resaved.getCreatedAt());
    }

    @Test
    void findAllByUserIdReturnsUnexpiredSessionsIncludingRevokedNewestFirst() throws InterruptedException {
        sessions.save(session("old", "u1", Duration.ofHours(1)));
        Thread.sleep(5);
        sessions.save(session("new", "u1", Duration.ofHours(1)));
        sessions.save(session("expired", "u1", Duration.ofSeconds(-5)));
        sessions.save(session("other-user", "u2", Duration.ofHours(1)));
        sessions.revokeById("old");

        List<AuthSessionModel> list = sessions.findAllByUserId("u1");
        assertEquals(List.of("new", "old"), list.stream().map(AuthSessionModel::getId).toList());
        assertTrue(list.get(1).isRevoked());
    }

    @Test
    void revokeByIdIsTargetedAndStampsRotatedAt() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sessions.save(session("s2", "u1", Duration.ofHours(1)));
        sessions.revokeById("s1");

        AuthSessionModel s1 = sessions.findById("s1").orElseThrow();
        assertTrue(s1.isRevoked());
        assertNotNull(s1.getRotatedAt());
        assertFalse(sessions.findById("s2").orElseThrow().isRevoked());
    }

    @Test
    void revokeAllAndRevokeAllExcept() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sessions.save(session("s2", "u1", Duration.ofHours(1)));
        sessions.save(session("s3", "u2", Duration.ofHours(1)));

        sessions.revokeAllByUserIdExcept("u1", "s1");
        assertFalse(sessions.findById("s1").orElseThrow().isRevoked());
        assertTrue(sessions.findById("s2").orElseThrow().isRevoked());
        assertFalse(sessions.findById("s3").orElseThrow().isRevoked());

        sessions.revokeAllByUserId("u1");
        assertTrue(sessions.findById("s1").orElseThrow().isRevoked());
        assertFalse(sessions.findById("s3").orElseThrow().isRevoked());
    }

    @Test
    void targetedUpdatesDoNotTouchOtherFields() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        Instant active = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        sessions.touchLastActiveAt("s1", active);
        sessions.updateGeolocation("s1", "{\"city\":\"Pune\"}");

        AuthSessionModel s = sessions.findById("s1").orElseThrow();
        assertEquals(active, s.getLastActiveAt());
        assertEquals("{\"city\":\"Pune\"}", s.getGeolocationData());
        assertEquals("10.0.0.1", s.getIpAddress());
        assertFalse(s.isRevoked());
    }

    // ── refresh-token version and rotation ────────────────────────────────────

    @Test
    void refreshVersionIsACompareAndSetAndAFullSaveCannotRewindIt() {
        AuthSessionModel s = new AuthSessionModel();
        s.setId("s1");
        s.setUserId("u1");
        s.setExpiresAt(Instant.now().plus(Duration.ofHours(1)));
        sessions.save(s);
        assertTrue(sessions.supportsRefreshVersions());

        assertTrue(sessions.advanceRefreshVersion("s1", 0));    // a document without the field counts as 0
        assertFalse(sessions.advanceRefreshVersion("s1", 0));
        assertTrue(sessions.advanceRefreshVersion("s1", 1));

        sessions.save(sessions.findById("s1").orElseThrow());
        assertFalse(sessions.advanceRefreshVersion("s1", 1));

        assertTrue(sessions.advanceRefreshVersion("s1", 7));
        assertFalse(sessions.advanceRefreshVersion("missing", 0));
    }

    @Test
    void theGraceCheckSeesOnlyTheTokenReplacedLastWithinTheWindowOnALiveSession() {
        AuthSessionModel s = new AuthSessionModel();
        s.setId("s1");
        s.setUserId("u1");
        s.setExpiresAt(Instant.now().plus(Duration.ofHours(1)));
        sessions.save(s);
        Instant before = Instant.now().minusSeconds(1);
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 0, before));

        assertTrue(sessions.advanceRefreshVersion("s1", 0));
        assertTrue(sessions.wasRefreshVersionAdvancedSince("s1", 0, before));
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 0, Instant.now().plusSeconds(1)));
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 1, before));

        assertTrue(sessions.advanceRefreshVersion("s1", 1));
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 0, before));

        sessions.save(sessions.findById("s1").orElseThrow());
        assertTrue(sessions.wasRefreshVersionAdvancedSince("s1", 1, before));

        sessions.revokeById("s1");
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 1, before));
    }

    @Test
    void recordRotationRefusesARevokedSession() {
        AuthSessionModel s = new AuthSessionModel();
        s.setId("s1");
        s.setUserId("u1");
        s.setExpiresAt(Instant.now().plus(Duration.ofHours(1)));
        sessions.save(s);
        Instant now = Instant.now();
        Instant newExpiry = now.plus(Duration.ofDays(7));

        assertTrue(sessions.recordRotation("s1", newExpiry, 604_800_000L, now));
        AuthSessionModel read = sessions.findById("s1").orElseThrow();
        assertEquals(newExpiry.truncatedTo(ChronoUnit.MILLIS), read.getExpiresAt());
        assertEquals(604_800_000L, read.getRefreshTtlMs());

        sessions.revokeById("s1");
        assertFalse(sessions.recordRotation("s1", newExpiry, 1L, now));
        assertTrue(sessions.findById("s1").orElseThrow().isRevoked());
    }
}
