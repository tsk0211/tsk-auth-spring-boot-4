package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.TskMongoUser;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class GenericMongoUserStoreTest extends AbstractMongoStoreTest {

    private GenericMongoUserStore store;

    @BeforeEach
    void setUp() {
        AtomicInteger seq = new AtomicInteger();
        store = new GenericMongoUserStore(mongo, TskMongoUser.class, new dev.tsk.auth.core.id.IdAssigner(spec -> "U-" + seq.incrementAndGet()));
    }

    private BaseUser user(String email, String username) {
        BaseUser u = new TskMongoUser();
        u.setEmail(email);
        u.setUsername(username);
        u.setCreatedAt(Instant.now());
        u.setUpdatedAt(Instant.now());
        return u;
    }

    @Test
    void saveGeneratesAnIdForNewUsersAndRoundTripsFields() {
        BaseUser u = user("a@x.com", "alice");
        u.setName("Alice");
        u.setMfaEnabled(true);
        u.setMfaType("TOTP");
        BaseUser saved = store.save(u);

        assertEquals("U-1", saved.getId());
        BaseUser read = store.findById("U-1").orElseThrow();
        assertEquals("a@x.com", read.getEmail());
        assertEquals("Alice", read.getName());
        assertTrue(read.isMfaEnabled());
        assertEquals("TOTP", read.getMfaType());
        assertEquals("ACTIVE", read.getStatus());
        assertTrue(read.isActive());
    }

    @Test
    void saveWithExistingIdUpdatesInPlace() {
        BaseUser saved = store.save(user("a@x.com", "alice"));
        saved.setName("Renamed");
        store.save(saved);

        assertEquals(1, store.findAll(0, 10, null).total());
        assertEquals("Renamed", store.findById(saved.getId()).orElseThrow().getName());
    }

    @Test
    void emailAndUsernameLookupsAreCaseInsensitive() {
        store.save(user("Mixed.Case@X.com", "AliceW"));

        assertTrue(store.findByEmail("mixed.case@x.com").isPresent());
        assertTrue(store.findByUsername("alicew").isPresent());
        assertTrue(store.existsByEmail("MIXED.CASE@X.COM"));
        assertTrue(store.existsByUsername("ALICEW"));
        assertFalse(store.existsByEmail("other@x.com"));
    }

    @Test
    void uniqueEmailIsEnforcedCaseInsensitivelyByTheDatabase() {
        store.save(user("dup@x.com", "one"));
        assertThrows(DuplicateKeyException.class, () -> store.save(user("DUP@x.com", "two")));
    }

    @Test
    void uniqueUsernameIsEnforcedCaseInsensitively() {
        store.save(user("a@x.com", "taken"));
        assertThrows(DuplicateKeyException.class, () -> store.save(user("b@x.com", "TAKEN")));
    }

    @Test
    void usersWithoutUsernameOrProviderDoNotCollideOnNull() {
        // username and providerId are optional — the partial unique indexes must not treat "absent" as a value.
        store.save(user("a@x.com", null));
        store.save(user("b@x.com", null));
        assertEquals(2, store.findAll(0, 10, null).total());
    }

    @Test
    void findExistingUsernamesReturnsLowercasedSubset() {
        store.save(user("a@x.com", "Alice"));
        store.save(user("b@x.com", "bob"));

        assertEquals(Set.of("alice", "bob"), store.findExistingUsernames(List.of("ALICE", "bob", "carol")));
        assertEquals(Set.of(), store.findExistingUsernames(List.of()));
    }

    @Test
    void deleteByIdRemovesTheUser() {
        BaseUser saved = store.save(user("a@x.com", "alice"));
        store.deleteById(saved.getId());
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

        PageResult<BaseUser> page = store.findAll(0, 2, "X.COM");
        assertEquals(5, page.total());
        assertEquals(2, page.items().size());
        assertEquals("user5@x.com", page.items().get(0).getEmail());

        PageResult<BaseUser> page3 = store.findAll(2, 2, "x.com");
        assertEquals(1, page3.items().size());
        assertEquals("user1@x.com", page3.items().get(0).getEmail());

        assertEquals(1, store.findAll(0, 10, "ZED").total());
        assertEquals(6, store.findAll(0, 10, "  ").total());
    }

    @Test
    void searchTreatsRegexMetacharactersLiterally() {
        store.save(user("plain@x.com", "plain"));
        // ".*" must not match everything
        assertEquals(0, store.findAll(0, 10, ".*").total());
    }
}
