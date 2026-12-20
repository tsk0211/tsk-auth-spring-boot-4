package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FactorStoreTest extends AbstractMongoStoreTest {

    private MongoFactorStore factors;

    @BeforeEach
    void setUp() {
        factors = new MongoFactorStore(mongo);
    }

    private Factor factor(String id, String userId, String type, FactorStatus status) {
        Factor f = new Factor();
        f.setId(id);
        f.setUserId(userId);
        f.setType(type);
        f.setStatus(status);
        f.setLabel("label-" + id);
        f.data("secret", "enc-" + id).data("address", "a@b.c");
        return f;
    }

    @Test
    void roundTripKeepsEveryField() {
        factors.create(factor("FA1", "u1", "TOTP", FactorStatus.ACTIVE));

        Factor loaded = factors.findById("FA1").orElseThrow();
        assertEquals("u1", loaded.getUserId());
        assertEquals("TOTP", loaded.getType());
        assertEquals(FactorStatus.ACTIVE, loaded.getStatus());
        assertEquals("label-FA1", loaded.getLabel());
        assertEquals("enc-FA1", loaded.data("secret"));
        assertEquals("a@b.c", loaded.data("address"));
        assertNull(loaded.getCounter());
        assertNotNull(loaded.getCreatedAt());
    }

    @Test
    void createGeneratesAnIdWhenNoneIsGiven() {
        Factor made = factors.create(factor(null, "u1", "TOTP", FactorStatus.PENDING));
        assertTrue(made.getId().startsWith("FA"), made.getId());
    }

    @Test
    void createRefusesToOverwriteAnExistingId() {
        factors.create(factor("FA1", "u1", "TOTP", FactorStatus.ACTIVE));
        assertThrows(DuplicateKeyException.class,
                () -> factors.create(factor("FA1", "u2", "EMAIL", FactorStatus.PENDING)));
    }

    @Test
    void findByUserIdReturnsOnlyThatUsersFactorsAndActiveFiltersPending() {
        factors.create(factor("FA1", "u1", "TOTP", FactorStatus.ACTIVE));
        factors.create(factor("FA2", "u1", "EMAIL", FactorStatus.PENDING));
        factors.create(factor("FA3", "u2", "TOTP", FactorStatus.ACTIVE));

        assertEquals(2, factors.findByUserId("u1").size());
        List<Factor> active = factors.findActiveByUserId("u1");
        assertEquals(1, active.size());
        assertEquals("FA1", active.get(0).getId());
        assertTrue(factors.findByUserId("nobody").isEmpty());
    }

    @Test
    void saveUpdatesStatusAndKeepsCreatedAt() {
        factors.create(factor("FA1", "u1", "TOTP", FactorStatus.PENDING));
        Factor pending = factors.findById("FA1").orElseThrow();
        Instant created = pending.getCreatedAt();

        pending.setStatus(FactorStatus.ACTIVE);
        factors.save(pending);

        Factor active = factors.findById("FA1").orElseThrow();
        assertEquals(FactorStatus.ACTIVE, active.getStatus());
        assertEquals(created, active.getCreatedAt());
    }

    @Test
    void advanceCounterOnlyMovesForwardAndOnlyOnceForTheSameValue() {
        factors.create(factor("FA1", "u1", "TOTP", FactorStatus.ACTIVE));
        Instant t = Instant.parse("2026-01-01T00:00:00Z");

        assertTrue(factors.advanceCounter("FA1", 100, t), "first use of a null counter wins");
        assertFalse(factors.advanceCounter("FA1", 100, t), "the same value again is a replay");
        assertFalse(factors.advanceCounter("FA1", 99, t), "an older value is a replay");
        assertTrue(factors.advanceCounter("FA1", 101, t));

        Factor loaded = factors.findById("FA1").orElseThrow();
        assertEquals(101L, loaded.getCounter());
        assertEquals(t, loaded.getLastUsedAt());
    }

    @Test
    void touchLastUsedAtStampsOnlyThatField() {
        factors.create(factor("FA1", "u1", "EMAIL", FactorStatus.ACTIVE));
        Instant t = Instant.parse("2026-02-02T00:00:00Z");

        factors.touchLastUsedAt("FA1", t);

        Factor loaded = factors.findById("FA1").orElseThrow();
        assertEquals(t, loaded.getLastUsedAt());
        assertNull(loaded.getCounter());
        assertEquals(FactorStatus.ACTIVE, loaded.getStatus());
    }

    @Test
    void deleteByIdAndByUserId() {
        factors.create(factor("FA1", "u1", "TOTP", FactorStatus.ACTIVE));
        factors.create(factor("FA2", "u1", "EMAIL", FactorStatus.ACTIVE));
        factors.create(factor("FA3", "u2", "TOTP", FactorStatus.ACTIVE));

        factors.deleteById("FA1");
        assertTrue(factors.findById("FA1").isEmpty());
        assertEquals(1, factors.findByUserId("u1").size());

        factors.deleteByUserId("u1");
        assertTrue(factors.findByUserId("u1").isEmpty());
        assertEquals(1, factors.findByUserId("u2").size());
    }
}
