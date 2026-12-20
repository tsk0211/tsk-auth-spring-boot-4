package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.core.bloom.BloomConfig;
import dev.tsk.auth.core.bloom.BloomFilter;
import dev.tsk.auth.core.bloom.InMemoryBloomFilter;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The filter may only ever save a database lookup for a name that was certainly never used. It must not be believed
 * before it has been filled, and it must never make a taken name look free.
 */
class BloomFilteredUserStoreTest {

    private UserStore db;
    private BloomFilter filter;
    private BloomFilteredUserStore store;

    private static BaseUser user(String id, String username) {
        BaseUser u = new BaseUser();
        u.setId(id);
        u.setUsername(username);
        return u;
    }

    @BeforeEach
    void setUp() {
        db = mock(UserStore.class);
        filter = new InMemoryBloomFilter(new BloomConfig(1 << 20, 7));
        store = new BloomFilteredUserStore(db, () -> filter);
    }

    @Test
    void beforeItIsFilledEveryQuestionGoesToTheDatabase() {
        when(db.existsByUsername("alice")).thenReturn(true);

        assertThat(store.isReady()).isFalse();
        assertThat(store.existsByUsername("alice")).isTrue();      // the filter is empty, but it is not believed yet
        verify(db).existsByUsername("alice");
    }

    @Test
    void aNameThatWasNeverUsedIsAnsweredWithoutTheDatabase() {
        store.markReady();

        assertThat(store.existsByUsername("nobody")).isFalse();
        assertThat(store.findByUsername("nobody")).isEmpty();
        verify(db, never()).existsByUsername(anyString());
        verify(db, never()).findByUsername(anyString());
        assertThat(store.lookupsAvoided()).isEqualTo(2);
    }

    @Test
    void aNameThatMayBeTakenIsSettledByTheDatabase_caseInsensitively() {
        BaseUser alice = user("u1", "Alice");
        when(db.existsByUsername("ALICE")).thenReturn(true);
        when(db.findByUsername("alice")).thenReturn(Optional.of(alice));
        when(db.create(any())).thenAnswer(i -> i.getArgument(0));
        store.markReady();
        store.create(alice);

        assertThat(store.existsByUsername("ALICE")).isTrue();
        assertThat(store.findByUsername("alice")).contains(alice);
        assertThat(store.lookupsPassedOn()).isEqualTo(2);
    }

    @Test
    void aFalsePositiveIsStillAnsweredByTheDatabase_soAFreeNameIsNeverRefused() {
        // a filter that says "maybe" to everything, as a badly undersized one nearly does
        BloomFilter alwaysMaybe = new BloomFilter() {
            @Override public void add(String item) { }
            @Override public boolean mightContain(String item) { return true; }
            @Override public String describe() { return "always-maybe"; }
        };
        BloomFilteredUserStore sloppy = new BloomFilteredUserStore(db, () -> alwaysMaybe);
        sloppy.markReady();
        when(db.existsByUsername("free-name")).thenReturn(false);

        assertThat(sloppy.existsByUsername("free-name")).isFalse();   // the database said so
        verify(db).existsByUsername("free-name");
    }

    @Test
    void everyWriteTeachesTheFilter_evenBeforeItIsReady() {
        when(db.save(any())).thenAnswer(i -> i.getArgument(0));
        when(db.create(any())).thenAnswer(i -> i.getArgument(0));

        store.create(user("u1", "carol"));
        store.save(user("u2", "  Dave "));
        store.save(user("u3", null));          // no username: nothing to learn

        assertThat(filter.mightContain("carol")).isTrue();
        assertThat(filter.mightContain("dave")).isTrue();
    }

    @Test
    void aNameIsLearnedBeforeTheWrite_soAFailedWriteLeavesOnlyAHarmlessFalsePositive() {
        when(db.create(any())).thenThrow(new IllegalStateException("unique violation"));
        try {
            store.create(user("u1", "erin"));
        } catch (IllegalStateException expected) {
            // the write failed
        }
        assertThat(filter.mightContain("erin")).isTrue();
    }

    @Test
    void theSuggestionLookupOnlyAsksTheDatabaseAboutNamesThatMayBeTaken() {
        store.markReady();
        filter.add("frank");
        when(db.findExistingUsernames(Set.of("frank"))).thenReturn(Set.of("frank"));

        Set<String> taken = store.findExistingUsernames(List.of("frank", "free1", "free2"));

        assertThat(taken).containsExactly("frank");
        verify(db).findExistingUsernames(Set.of("frank"));
    }

    @Test
    void ifNoCandidateMayBeTakenTheDatabaseIsNotAsked() {
        store.markReady();

        assertThat(store.findExistingUsernames(List.of("free1", "free2"))).isEmpty();
        verify(db, never()).findExistingUsernames(any());
    }

    @Test
    void warmUpFillsTheFilterFromEveryPageThenStartsTrustingIt() {
        List<BaseUser> all = new ArrayList<>();
        for (int i = 0; i < 25; i++) all.add(user("u" + i, "name" + i));
        all.add(user("noname", null));
        when(db.findAll(anyInt(), anyInt(), isNull())).thenAnswer(inv -> {
            int page = inv.getArgument(0);
            int size = inv.getArgument(1);
            int from = Math.min(page * size, all.size());
            return new PageResult<>(all.subList(from, Math.min(from + size, all.size())), page, size, all.size());
        });

        long added = store.warmUp(10);

        assertThat(added).isEqualTo(25);
        assertThat(store.isReady()).isTrue();
        for (int i = 0; i < 25; i++) assertThat(filter.mightContain("name" + i)).isTrue();
        assertThat(store.existsByUsername("never-existed")).isFalse();
        verify(db, never()).existsByUsername("never-existed");
    }

    @Test
    void aFailedWarmUpLeavesTheFilterOff() {
        when(db.findAll(anyInt(), anyInt(), isNull())).thenThrow(new IllegalStateException("db down"));
        when(db.existsByUsername("alice")).thenReturn(true);

        try {
            store.warmUp(10);
        } catch (IllegalStateException expected) {
            // reported by the caller
        }

        assertThat(store.isReady()).isFalse();
        assertThat(store.existsByUsername("alice")).isTrue();       // still answered by the database
    }

    @Test
    void everythingElseIsPassedThrough() {
        BaseUser u = user("u1", "gina");
        when(db.findById("u1")).thenReturn(Optional.of(u));
        when(db.existsByEmail("a@b.c")).thenReturn(true);

        assertThat(store.findById("u1")).contains(u);
        assertThat(store.existsByEmail("a@b.c")).isTrue();
        store.deleteById("u1");
        verify(db).deleteById("u1");
    }
}
