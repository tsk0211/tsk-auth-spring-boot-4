package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaTokenCutoffRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class JpaTokenCutoffStoreTest extends AbstractJpaStoreTest {

    @Autowired JpaTokenCutoffRepository repo;

    private JpaTokenCutoffStore store;

    @BeforeEach
    void setUp() {
        store = new JpaTokenCutoffStore(repo);
    }

    @Test
    void noCutoffUntilOneIsSet() {
        assertTrue(store.findCutoff("u1").isEmpty());
    }

    @Test
    void roundTripsAndReplaces() {
        Instant first = Instant.parse("2026-10-02T10:00:00.123Z");
        store.setCutoff("u1", first);
        sync();
        assertEquals(first, store.findCutoff("u1").orElseThrow());

        Instant later = first.plusSeconds(60);
        store.setCutoff("u1", later);
        sync();
        assertEquals(later, store.findCutoff("u1").orElseThrow());
        assertEquals(1L, repo.count());
    }

    @Test
    void usersAreIndependent() {
        store.setCutoff("u1", Instant.parse("2026-10-02T10:00:00Z"));
        sync();
        assertTrue(store.findCutoff("u2").isEmpty());
    }
}
