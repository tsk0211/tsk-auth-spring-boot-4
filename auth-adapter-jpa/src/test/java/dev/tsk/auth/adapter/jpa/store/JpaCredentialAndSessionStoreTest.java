package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaAuthSessionRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaUserCredentialRepository;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.UserCredential;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JpaCredentialAndSessionStoreTest extends AbstractJpaStoreTest {

    @Autowired JpaUserCredentialRepository credentialRepo;
    @Autowired JpaAuthSessionRepository sessionRepo;

    private JpaCredentialStore credentials;
    private JpaSessionStore sessions;

    @BeforeEach
    void setUp() {
        credentials = new JpaCredentialStore(credentialRepo);
        sessions = new JpaSessionStore(sessionRepo);
    }

    // ── credentials ───────────────────────────────────────────────────────────

    @Test
    void credentialRoundTripAndUpdatedAtIsStamped() {
        UserCredential c = new UserCredential("u1");
        c.setPasswordHash("pw");
        c.setPinHash("pin");
        c.setTotpSecret("enc-secret");
        c.setBackupCodesEncrypted("enc-codes");
        assertNotNull(credentials.save(c).getUpdatedAt());
        sync();

        UserCredential read = credentials.findByUserId("u1").orElseThrow();
        assertEquals("pw", read.getPasswordHash());
        assertEquals("pin", read.getPinHash());
        assertEquals("enc-secret", read.getTotpSecret());
        assertEquals("enc-codes", read.getBackupCodesEncrypted());
        assertFalse(read.isResetTokenUsed());
    }

    @Test
    void resetTokenLookupAndClearing() {
        UserCredential c = new UserCredential("u1");
        c.setResetTokenHash("hash-1");
        c.setResetTokenExpiresAt(Instant.now().plus(Duration.ofMinutes(15)));
        credentials.save(c);
        sync();

        assertEquals("u1", credentials.findByResetTokenHash("hash-1").orElseThrow().getUserId());
        assertTrue(credentials.findByResetTokenHash("nope").isEmpty());

        UserCredential loaded = credentials.findByUserId("u1").orElseThrow();
        loaded.clearResetToken();
        credentials.save(loaded);
        sync();
        assertTrue(credentials.findByResetTokenHash("hash-1").isEmpty());
    }

    @Test
    void resetTokenHashIsUniqueButManyCredentialsMayHaveNone() {
        credentials.save(new UserCredential("u1"));
        credentials.save(new UserCredential("u2"));
        UserCredential a = new UserCredential("u3");
        a.setResetTokenHash("same");
        credentials.save(a);
        em.flush();

        UserCredential b = new UserCredential("u4");
        b.setResetTokenHash("same");
        assertConstraintViolation(() -> {
            credentials.save(b);
            em.flush();
        });
    }

    @Test
    void credentialDelete() {
        credentials.save(new UserCredential("u1"));
        sync();
        credentials.deleteByUserId("u1");
        sync();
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
    void sessionRoundTripStampsCreatedAt() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sync();
        AuthSessionModel read = sessions.findById("s1").orElseThrow();
        assertEquals("u1", read.getUserId());
        assertEquals("Chrome on Linux", read.getDeviceInfo());
        assertEquals(1000L, read.getRefreshTtlMs());
        assertNotNull(read.getCreatedAt());
        assertFalse(read.isRevoked());
    }

    @Test
    void createRefusesAnIdThatAlreadyExistsInsteadOfOverwriting() {
        sessions.create(session("s1", "u1", Duration.ofHours(1)));

        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> sessions.create(session("s1", "someone-else", Duration.ofHours(1))));
        assertEquals("u1", sessions.findById("s1").orElseThrow().getUserId());
    }

    @Test
    void resavingASessionKeepsItsStoredCreatedAt() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sync();
        Instant original = sessions.findById("s1").orElseThrow().getCreatedAt();

        AuthSessionModel again = session("s1", "u1", Duration.ofHours(2));
        again.setCreatedAt(Instant.now().plus(Duration.ofDays(1)));   // a caller-supplied value must not win
        sessions.save(again);
        sync();

        assertEquals(original.truncatedTo(ChronoUnit.MILLIS), sessions.findById("s1").orElseThrow().getCreatedAt().truncatedTo(ChronoUnit.MILLIS));
    }

    @Test
    void findAllByUserIdReturnsUnexpiredSessionsIncludingRevokedNewestFirst() throws InterruptedException {
        sessions.save(session("old", "u1", Duration.ofHours(1)));
        em.flush();
        Thread.sleep(5);
        sessions.save(session("new", "u1", Duration.ofHours(1)));
        sessions.save(session("expired", "u1", Duration.ofSeconds(-5)));
        sessions.save(session("other-user", "u2", Duration.ofHours(1)));
        sync();
        sessions.revokeById("old");
        sync();

        List<AuthSessionModel> list = sessions.findAllByUserId("u1");
        assertEquals(List.of("new", "old"), list.stream().map(AuthSessionModel::getId).toList());
        assertTrue(list.get(1).isRevoked());
    }

    @Test
    void revokeByIdIsTargetedAndStampsRotatedAt() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sessions.save(session("s2", "u1", Duration.ofHours(1)));
        sync();
        sessions.revokeById("s1");
        sync();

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
        sync();

        sessions.revokeAllByUserIdExcept("u1", "s1");
        sync();
        assertFalse(sessions.findById("s1").orElseThrow().isRevoked());
        assertTrue(sessions.findById("s2").orElseThrow().isRevoked());
        assertFalse(sessions.findById("s3").orElseThrow().isRevoked());

        sessions.revokeAllByUserId("u1");
        sync();
        assertTrue(sessions.findById("s1").orElseThrow().isRevoked());
        assertFalse(sessions.findById("s3").orElseThrow().isRevoked());
    }

    @Test
    void targetedUpdatesDoNotTouchOtherFields() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sync();
        Instant active = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        sessions.touchLastActiveAt("s1", active);
        sessions.updateGeolocation("s1", "{\"city\":\"Pune\"}");
        sync();

        AuthSessionModel s = sessions.findById("s1").orElseThrow();
        assertEquals(active, s.getLastActiveAt().truncatedTo(ChronoUnit.MILLIS));
        assertEquals("{\"city\":\"Pune\"}", s.getGeolocationData());
        assertEquals("10.0.0.1", s.getIpAddress());
        assertFalse(s.isRevoked());
    }

    // ── refresh-token version and rotation ────────────────────────────────────

    @Test
    void refreshVersionIsACompareAndSetAndAFullSaveCannotRewindIt() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sync();
        assertTrue(sessions.supportsRefreshVersions());

        assertTrue(sessions.advanceRefreshVersion("s1", 0));    // token 0 used, token 1 is now the current one
        assertFalse(sessions.advanceRefreshVersion("s1", 0));   // token 0 again: reuse
        assertTrue(sessions.advanceRefreshVersion("s1", 1));    // token 1 used, token 2 is current

        sync();
        sessions.save(sessions.findById("s1").orElseThrow());   // writing the whole row back ...
        sync();
        assertFalse(sessions.advanceRefreshVersion("s1", 1));   // ... must not make token 1 usable again

        assertTrue(sessions.advanceRefreshVersion("s1", 7));    // a token from another detector is adopted
        assertFalse(sessions.advanceRefreshVersion("s1", 3));
        assertFalse(sessions.advanceRefreshVersion("missing", 0));
    }

    @Test
    void theGraceCheckSeesOnlyTheTokenReplacedLastWithinTheWindowOnALiveSession() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sync();
        Instant before = Instant.now().minusSeconds(1);
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 0, before));  // never advanced: no grace

        assertTrue(sessions.advanceRefreshVersion("s1", 0));
        sync();
        assertTrue(sessions.wasRefreshVersionAdvancedSince("s1", 0, before));   // token 0 replaced just now
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 0, Instant.now().plusSeconds(1))); // past the window
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 1, before));  // token 1 is current, not replaced

        assertTrue(sessions.advanceRefreshVersion("s1", 1));
        sync();
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 0, before));  // two rotations old: reuse

        sessions.save(sessions.findById("s1").orElseThrow());                   // a full save keeps the time
        sync();
        assertTrue(sessions.wasRefreshVersionAdvancedSince("s1", 1, before));

        sessions.revokeById("s1");
        sync();
        assertFalse(sessions.wasRefreshVersionAdvancedSince("s1", 1, before));  // a revoked session gets no grace
        assertFalse(sessions.wasRefreshVersionAdvancedSince("missing", 0, before));
    }

    @Test
    void recordRotationChangesOnlyWhatARefreshChangesAndRefusesARevokedSession() {
        sessions.save(session("s1", "u1", Duration.ofHours(1)));
        sync();
        Instant now = Instant.now();
        Instant newExpiry = now.plus(Duration.ofDays(7));

        assertTrue(sessions.recordRotation("s1", newExpiry, 604_800_000L, now));
        em.clear();
        AuthSessionModel read = sessions.findById("s1").orElseThrow();
        assertEquals(newExpiry.truncatedTo(ChronoUnit.MILLIS), read.getExpiresAt().truncatedTo(ChronoUnit.MILLIS));
        assertEquals(604_800_000L, read.getRefreshTtlMs());
        assertNotNull(read.getRotatedAt());
        assertEquals("Chrome on Linux", read.getDeviceInfo());   // untouched

        sessions.revokeById("s1");
        assertFalse(sessions.recordRotation("s1", newExpiry, 1L, now));   // a logout is not undone by a refresh
        em.clear();
        assertTrue(sessions.findById("s1").orElseThrow().isRevoked());
        assertFalse(sessions.recordRotation("missing", newExpiry, 1L, now));
    }
}
