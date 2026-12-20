package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaLinkedIdentityRepository;
import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.port.IdentityStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JpaIdentityStoreTest extends AbstractJpaStoreTest {

    @Autowired JpaLinkedIdentityRepository repo;

    private JpaIdentityStore store;

    @BeforeEach
    void setUp() {
        store = new JpaIdentityStore(repo);
    }

    @Test
    void anExternalAccountResolvesToItsUser() {
        store.link("u1", "google", "sub-1");
        sync();

        assertEquals("u1", store.findUserId("google", "sub-1").orElseThrow());
        assertTrue(store.findUserId("github", "sub-1").isEmpty(), "same id at another provider is another account");
        assertTrue(store.findUserId("google", "nobody").isEmpty());
    }

    @Test
    void aUserCanHaveSeveralProvidersOldestFirst() throws InterruptedException {
        store.link("u1", "google", "sub-1");
        Thread.sleep(5);
        store.link("u1", "github", "gh-1");
        store.link("u2", "google", "sub-2");
        sync();

        List<LinkedIdentity> mine = store.findByUserId("u1");
        assertEquals(List.of("google", "github"), mine.stream().map(LinkedIdentity::provider).toList());
        assertEquals(1, store.findByUserId("u2").size());
        assertTrue(store.findByUserId("nobody").isEmpty());
    }

    @Test
    void linkingTheSameAccountToTheSameUserAgainChangesNothing() {
        LinkedIdentity first = store.link("u1", "google", "sub-1");
        sync();
        LinkedIdentity again = store.link("u1", "google", "sub-1");
        sync();

        assertEquals(first.linkedAt(), again.linkedAt());
        assertEquals(1L, repo.count());
    }

    @Test
    void anAccountLinkedToOneUserCannotBeLinkedToAnother() {
        store.link("u1", "google", "sub-1");
        sync();

        assertThrows(IdentityStore.IdentityConflictException.class, () -> store.link("u2", "google", "sub-1"));
        assertEquals("u1", store.findUserId("google", "sub-1").orElseThrow(), "the first owner keeps it");
    }

    @Test
    void deletingAUserRemovesOnlyTheirIdentities() {
        store.link("u1", "google", "sub-1");
        store.link("u1", "github", "gh-1");
        store.link("u2", "google", "sub-2");
        sync();

        store.deleteByUserId("u1");
        sync();

        assertTrue(store.findByUserId("u1").isEmpty());
        assertEquals(1, store.findByUserId("u2").size());
    }
}
