package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaEmailTemplateRepository;
import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.model.EmailTemplateRecord.Status;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.*;

class JpaEmailTemplateStoreTest extends AbstractJpaStoreTest {

    @Autowired JpaEmailTemplateRepository repo;

    private JpaEmailTemplateStore store;
    private final Instant t0 = Instant.parse("2026-10-02T10:00:00Z");

    @BeforeEach
    void setUp() {
        store = new JpaEmailTemplateStore(repo);
    }

    @Test
    void aDraftRoundTripsAndGetsVersionOne() {
        EmailTemplateRecord saved = store.saveDraft("VERIFY_EMAIL", "Subject", "<p>Hi</p>", "Hi", "owner", t0);
        sync();
        assertEquals(1, saved.getVersion());
        assertEquals(Status.DRAFT, saved.getStatus());
        EmailTemplateRecord read = store.findDraft("VERIFY_EMAIL").orElseThrow();
        assertEquals("Subject", read.getSubject());
        assertEquals("<p>Hi</p>", read.getHtml());
        assertEquals("Hi", read.getText());
        assertEquals("owner", read.getUpdatedBy());
        assertEquals(t0, read.getUpdatedAt().truncatedTo(ChronoUnit.SECONDS));
        assertTrue(store.findPublished("VERIFY_EMAIL").isEmpty());
    }

    @Test
    void savingTheDraftAgainReplacesItInsteadOfAddingVersions() {
        store.saveDraft("K", "One", "<p>1</p>", null, "o", t0);
        sync();
        EmailTemplateRecord second = store.saveDraft("K", "Two", "<p>2</p>", null, "o", t0.plusSeconds(5));
        sync();
        assertEquals(1, second.getVersion());
        assertEquals(1, store.findAllVersions("K").size());
        assertEquals("Two", store.findDraft("K").orElseThrow().getSubject());
    }

    @Test
    void publishingMakesTheDraftLiveAndArchivesThePreviousOne() {
        store.saveDraft("K", "v1", "<p>1</p>", null, "o", t0);
        sync();
        store.publish("K", 1, "owner", t0.plusSeconds(1));
        sync();
        assertEquals(1, store.findPublished("K").orElseThrow().getVersion());
        assertTrue(store.findDraft("K").isEmpty());

        store.saveDraft("K", "v2", "<p>2</p>", null, "o", t0.plusSeconds(2));
        sync();
        assertEquals(2, store.findDraft("K").orElseThrow().getVersion());
        store.publish("K", 2, "owner", t0.plusSeconds(3));
        sync();

        assertEquals(2, store.findPublished("K").orElseThrow().getVersion());
        assertEquals(Status.ARCHIVED, store.findVersion("K", 1).orElseThrow().getStatus());
        assertEquals("owner", store.findPublished("K").orElseThrow().getPublishedBy());
        assertEquals(2, store.findAllVersions("K").size());
        assertEquals(2, store.findAllVersions("K").get(0).getVersion());   // newest first
    }

    @Test
    void anArchivedVersionCanBePublishedAgainAsARollback() {
        store.saveDraft("K", "v1", "<p>1</p>", null, "o", t0);
        sync();
        store.publish("K", 1, "o", t0);
        sync();
        store.saveDraft("K", "v2", "<p>2</p>", null, "o", t0);
        sync();
        store.publish("K", 2, "o", t0);
        sync();

        store.publish("K", 1, "o", t0.plusSeconds(9));
        sync();
        assertEquals(1, store.findPublished("K").orElseThrow().getVersion());
        assertEquals(Status.ARCHIVED, store.findVersion("K", 2).orElseThrow().getStatus());
    }

    @Test
    void unpublishRevertsToTheBuiltInAndPublishingAnUnknownVersionDoesNothing() {
        store.saveDraft("K", "v1", "<p>1</p>", null, "o", t0);
        sync();
        store.publish("K", 1, "o", t0);
        sync();
        assertTrue(store.unpublish("K"));
        sync();
        assertTrue(store.findPublished("K").isEmpty());
        assertFalse(store.unpublish("K"));
        assertTrue(store.publish("K", 99, "o", t0).isEmpty());
    }

    @Test
    void deleteDraftRemovesOnlyTheDraft() {
        store.saveDraft("K", "v1", "<p>1</p>", null, "o", t0);
        sync();
        store.publish("K", 1, "o", t0);
        sync();
        store.saveDraft("K", "v2", "<p>2</p>", null, "o", t0);
        sync();
        assertTrue(store.deleteDraft("K"));
        sync();
        assertTrue(store.findDraft("K").isEmpty());
        assertTrue(store.findPublished("K").isPresent());
        assertFalse(store.deleteDraft("K"));
    }

    @Test
    void keysAreIndependent() {
        store.saveDraft("A", "a", "<p>a</p>", null, "o", t0);
        store.saveDraft("B", "b", "<p>b</p>", null, "o", t0);
        sync();
        assertEquals(1, store.findDraft("A").orElseThrow().getVersion());
        assertEquals(1, store.findDraft("B").orElseThrow().getVersion());
        assertEquals("b", store.findDraft("B").orElseThrow().getSubject());
    }
}
