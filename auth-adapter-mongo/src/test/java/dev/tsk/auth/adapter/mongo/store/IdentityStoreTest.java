package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.port.IdentityStore;
import org.bson.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class IdentityStoreTest extends AbstractMongoStoreTest {

    private MongoIdentityStore store;

    @BeforeEach
    void setUp() {
        store = new MongoIdentityStore(mongo);
    }

    @Test
    void anExternalAccountResolvesToItsUser() {
        store.link("u1", "google", "sub-1");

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

        List<LinkedIdentity> mine = store.findByUserId("u1");
        assertEquals(List.of("google", "github"), mine.stream().map(LinkedIdentity::provider).toList());
        assertEquals(1, store.findByUserId("u2").size());
        assertTrue(store.findByUserId("nobody").isEmpty());
    }

    @Test
    void linkingTheSameAccountToTheSameUserAgainChangesNothing() {
        LinkedIdentity first = store.link("u1", "google", "sub-1");
        LinkedIdentity again = store.link("u1", "google", "sub-1");

        assertEquals(first.linkedAt(), again.linkedAt());
        assertEquals(1, store.findByUserId("u1").size());
    }

    @Test
    void anAccountLinkedToOneUserCannotBeLinkedToAnother() {
        store.link("u1", "google", "sub-1");

        assertThrows(IdentityStore.IdentityConflictException.class, () -> store.link("u2", "google", "sub-1"));
        assertEquals("u1", store.findUserId("google", "sub-1").orElseThrow(), "the first owner keeps it");
    }

    @Test
    void deletingAUserRemovesOnlyTheirIdentities() {
        store.link("u1", "google", "sub-1");
        store.link("u1", "github", "gh-1");
        store.link("u2", "google", "sub-2");

        store.deleteByUserId("u1");

        assertTrue(store.findByUserId("u1").isEmpty());
        assertEquals(1, store.findByUserId("u2").size());
    }

    @Test
    void theSingleProviderPairOldUserDocumentsCarriedIsCopiedOverOnce() {
        String users = mongo.getCollectionName(dev.tsk.auth.adapter.mongo.entity.TskMongoUser.class);
        mongo.getCollection(users).insertMany(List.of(
                new Document("_id", "old-google").append("email", "g@x.com").append("provider", "google").append("providerId", "sub-1"),
                new Document("_id", "old-local").append("email", "l@x.com").append("provider", "local"),
                new Document("_id", "old-none").append("email", "n@x.com")));
        // the schema initializer already ran (and marked itself done) before these documents existed
        mongo.getCollection("tsk_auth_meta").deleteOne(new Document("_id", "identity-backfill-v1"));

        newInitializer(false).initialize();

        assertEquals("old-google", store.findUserId("google", "sub-1").orElseThrow());
        assertEquals(1L, mongo.getCollection("tsk_auth_user_identity").countDocuments(), "local and provider-less users add nothing");

        // running again (another instance, a restart) neither duplicates nor fails
        newInitializer(false).initialize();
        assertEquals(1L, mongo.getCollection("tsk_auth_user_identity").countDocuments());
    }
}
