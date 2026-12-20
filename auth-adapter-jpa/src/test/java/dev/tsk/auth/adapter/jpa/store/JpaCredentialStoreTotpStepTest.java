package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaUserCredentialRepository;
import dev.tsk.auth.core.model.UserCredential;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The TOTP replay marker on the JPA credential store: the atomic compare-and-set, and that a
 * whole-row save can never move it backwards. Schema comes from the entities (create-drop on H2) —
 * the migration is covered separately by the Flyway-based RBAC tests' H2-safe copies.
 */
class JpaCredentialStoreTotpStepTest extends AbstractJpaStoreTest {

    @Autowired JpaUserCredentialRepository repo;

    private JpaCredentialStore store;

    @BeforeEach
    void setUp() {
        store = new JpaCredentialStore(repo);
        store.save(new UserCredential("u1"));
        reload();
    }

    /** Pushes pending changes and drops the persistence-context cache so reads hit the database. */
    private UserCredential reload() {
        sync();
        return store.findByUserId("u1").orElseThrow();
    }

    @Test
    void advanceMovesTheStepForwardOnlyWhenNewer() {
        assertNull(reload().getLastUsedTotpStep());

        assertTrue(store.advanceLastUsedTotpStep("u1", 100));   // first ever
        assertEquals(100L, reload().getLastUsedTotpStep());

        assertFalse(store.advanceLastUsedTotpStep("u1", 100));  // same step = replay
        assertFalse(store.advanceLastUsedTotpStep("u1", 99));   // older = replay
        assertEquals(100L, reload().getLastUsedTotpStep());

        assertTrue(store.advanceLastUsedTotpStep("u1", 101));   // genuinely newer
        assertEquals(101L, reload().getLastUsedTotpStep());
    }

    @Test
    void advanceForAnUnknownUserIsFalseAndCreatesNothing() {
        assertFalse(store.advanceLastUsedTotpStep("nobody", 5));
        assertTrue(store.findByUserId("nobody").isEmpty());
    }

    @Test
    void advanceTouchesNoOtherColumn() {
        UserCredential c = reload();
        c.setPasswordHash("hash");
        c.setPinHash("pin");
        store.save(c);
        reload();

        store.advanceLastUsedTotpStep("u1", 7);

        UserCredential after = reload();
        assertEquals("hash", after.getPasswordHash());
        assertEquals("pin", after.getPinHash());
        assertEquals(7L, after.getLastUsedTotpStep());
    }

    @Test
    void aStaleWholeRowSaveCannotMoveTheStepBackwards() {
        UserCredential staleCopy = reload();            // read BEFORE the login below (step still null)
        store.advanceLastUsedTotpStep("u1", 50);        // a login advances the step
        reload();

        staleCopy.setPasswordHash("changed-concurrently");
        store.save(staleCopy);                          // e.g. a password change holding the old copy

        UserCredential after = reload();
        assertEquals("changed-concurrently", after.getPasswordHash());
        assertEquals(50L, after.getLastUsedTotpStep()); // replay marker survived
        assertFalse(store.advanceLastUsedTotpStep("u1", 50));
    }

    @Test
    void saveStillPersistsALegitimateNewerStep() {
        UserCredential c = reload();
        c.setLastUsedTotpStep(12L);
        store.save(c);
        assertEquals(12L, reload().getLastUsedTotpStep());
    }

    // ── reset-link redemption ─────────────────────────────────────────────────

    private void pendingReset(java.time.Instant expiresAt) {
        UserCredential c = reload();
        c.setPasswordHash("hash");
        c.setResetTokenHash("reset-hash");
        c.setResetTokenExpiresAt(expiresAt);
        store.save(c);
        reload();
    }

    @Test
    void aResetTokenCanBeConsumedExactlyOnce() {
        pendingReset(java.time.Instant.now().plusSeconds(600));

        assertTrue(store.consumeResetToken("reset-hash", java.time.Instant.now()));
        UserCredential after = reload();
        assertNull(after.getResetTokenHash());
        assertNull(after.getResetTokenExpiresAt());
        assertEquals("hash", after.getPasswordHash());   // nothing else touched

        assertFalse(store.consumeResetToken("reset-hash", java.time.Instant.now()));
    }

    @Test
    void anExpiredOrUnknownResetTokenIsNotConsumed() {
        pendingReset(java.time.Instant.now().minusSeconds(1));

        assertFalse(store.consumeResetToken("reset-hash", java.time.Instant.now()));
        assertFalse(store.consumeResetToken("no-such-hash", java.time.Instant.now()));
        assertEquals("reset-hash", reload().getResetTokenHash());
    }
}
