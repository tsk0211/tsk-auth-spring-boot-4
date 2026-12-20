package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.TskJpaUser;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class JpaUserStoreTest extends AbstractJpaStoreTest {

    private GenericJpaUserStore store;

    @BeforeEach
    void setUp() {
        AtomicInteger seq = new AtomicInteger();
        store = new GenericJpaUserStore(em, "TskJpaUser", new dev.tsk.auth.core.id.IdAssigner(spec -> "U-" + seq.incrementAndGet()));
    }

    private BaseUser user(String email, String username) {
        BaseUser u = new TskJpaUser();
        u.setEmail(email);
        u.setUsername(username);
        u.setCreatedAt(Instant.now());
        u.setUpdatedAt(Instant.now());
        return u;
    }

    @Test
    void saveGeneratesAnIdAndRoundTripsFields() {
        BaseUser u = user("a@x.com", "alice");
        u.setName("Alice");
        u.setMfaEnabled(true);
        u.setMfaType("TOTP");
        assertEquals("U-1", store.save(u).getId());
        sync();

        BaseUser read = store.findById("U-1").orElseThrow();
        assertEquals("a@x.com", read.getEmail());
        assertEquals("Alice", read.getName());
        assertTrue(read.isMfaEnabled());
        assertEquals("TOTP", read.getMfaType());
        assertEquals("ACTIVE", read.getStatus());
    }

    @Test
    void saveWithAnExistingIdUpdatesInPlace() {
        BaseUser saved = store.save(user("a@x.com", "alice"));
        sync();
        saved.setName("Renamed");
        store.save(saved);
        sync();

        assertEquals(1, store.findAll(0, 10, null).total());
        assertEquals("Renamed", store.findById(saved.getId()).orElseThrow().getName());
    }

    @Test
    void emailAndUsernameLookupsAreCaseInsensitive() {
        store.save(user("Mixed.Case@X.com", "AliceW"));
        sync();
        assertTrue(store.findByEmail("mixed.case@x.com").isPresent());
        assertTrue(store.findByUsername("alicew").isPresent());
        assertTrue(store.existsByEmail("MIXED.CASE@X.COM"));
        assertTrue(store.existsByUsername("ALICEW"));
        assertFalse(store.existsByEmail("other@x.com"));
    }

    @Test
    void uniqueEmailAndUsernameAreEnforcedForExactDuplicates() {
        store.save(user("dup@x.com", "one"));
        em.flush();
        assertConstraintViolation(() -> {
            store.save(user("dup@x.com", "two"));
            em.flush();
        });
    }

    @Test
    void uniqueUsernameIsEnforcedForExactDuplicates() {
        store.save(user("a@x.com", "taken"));
        em.flush();
        assertConstraintViolation(() -> {
            store.save(user("b@x.com", "taken"));
            em.flush();
        });
    }

    @Test
    void usersWithoutUsernameOrProviderDoNotCollide() {
        store.save(user("a@x.com", null));
        store.save(user("b@x.com", null));
        em.flush();
        assertEquals(2, store.findAll(0, 10, null).total());
    }

    @Test
    void findExistingUsernamesReturnsLowercasedSubset() {
        store.save(user("a@x.com", "Alice"));
        store.save(user("b@x.com", "bob"));
        sync();
        assertEquals(Set.of("alice", "bob"), store.findExistingUsernames(List.of("ALICE", "bob", "carol")));
        assertEquals(Set.of(), store.findExistingUsernames(List.of()));
    }

    @Test
    void deleteByIdRemovesTheUser() {
        BaseUser saved = store.save(user("a@x.com", "alice"));
        sync();
        store.deleteById(saved.getId());
        sync();
        assertTrue(store.findById(saved.getId()).isEmpty());
    }

    @Test
    void findAllPagesNewestFirstAndFiltersBySubstring() {
        for (int i = 1; i <= 5; i++) {
            BaseUser u = user("user" + i + "@x.com", "name" + i);
            u.setCreatedAt(Instant.parse("2025-01-0" + i + "T00:00:00Z"));
            store.save(u);
        }
        store.save(user("special@other.org", "zed"));
        sync();

        PageResult<BaseUser> page = store.findAll(0, 2, "X.COM");
        assertEquals(5, page.total());
        assertEquals("user5@x.com", page.items().get(0).getEmail());
        assertEquals(1, store.findAll(2, 2, "x.com").items().size());
        assertEquals(1, store.findAll(0, 10, "ZED").total());
        assertEquals(6, store.findAll(0, 10, "  ").total());
    }
}
