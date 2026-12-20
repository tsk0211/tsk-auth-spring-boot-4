package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.model.EmailTemplateRecord.Status;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class EmailTemplateAndCutoffStoreTest extends AbstractMongoStoreTest {

    private MongoEmailTemplateStore templates;
    private MongoTokenCutoffStore cutoffs;
    private final Instant t0 = Instant.parse("2026-10-02T10:00:00Z");

    @BeforeEach
    void setUp() {
        templates = new MongoEmailTemplateStore(mongo);
        cutoffs = new MongoTokenCutoffStore(mongo);
    }

    @Test
    void draftRoundTripsAndIsReplacedNotDuplicated() {
        EmailTemplateRecord first = templates.saveDraft("K", "One", "<p>1</p>", "1", "owner", t0);
        assertEquals(1, first.getVersion());
        assertEquals(Status.DRAFT, first.getStatus());
        templates.saveDraft("K", "Two", "<p>2</p>", null, "owner", t0.plusSeconds(1));
        assertEquals(1, templates.findAllVersions("K").size());
        EmailTemplateRecord read = templates.findDraft("K").orElseThrow();
        assertEquals("Two", read.getSubject());
        assertNull(read.getText());
        assertEquals(t0.plusSeconds(1), read.getUpdatedAt());
    }

    @Test
    void publishArchivesThePreviousAndRollbackWorks() {
        templates.saveDraft("K", "v1", "<p>1</p>", null, "o", t0);
        templates.publish("K", 1, "owner", t0);
        templates.saveDraft("K", "v2", "<p>2</p>", null, "o", t0);
        assertEquals(2, templates.findDraft("K").orElseThrow().getVersion());
        templates.publish("K", 2, "owner", t0.plusSeconds(1));

        assertEquals(2, templates.findPublished("K").orElseThrow().getVersion());
        assertEquals(Status.ARCHIVED, templates.findVersion("K", 1).orElseThrow().getStatus());
        assertEquals("owner", templates.findPublished("K").orElseThrow().getPublishedBy());
        assertEquals(2, templates.findAllVersions("K").get(0).getVersion());   // newest first

        templates.publish("K", 1, "owner", t0.plusSeconds(2));
        assertEquals(1, templates.findPublished("K").orElseThrow().getVersion());
        assertEquals(Status.ARCHIVED, templates.findVersion("K", 2).orElseThrow().getStatus());
    }

    @Test
    void unpublishDeleteDraftAndUnknownVersion() {
        templates.saveDraft("K", "v1", "<p>1</p>", null, "o", t0);
        templates.publish("K", 1, "o", t0);
        templates.saveDraft("K", "v2", "<p>2</p>", null, "o", t0);
        assertTrue(templates.deleteDraft("K"));
        assertFalse(templates.deleteDraft("K"));
        assertTrue(templates.findPublished("K").isPresent());
        assertTrue(templates.unpublish("K"));
        assertTrue(templates.findPublished("K").isEmpty());
        assertFalse(templates.unpublish("K"));
        assertTrue(templates.publish("K", 99, "o", t0).isEmpty());
    }

    @Test
    void tokenCutoffRoundTripsAndReplaces() {
        assertTrue(cutoffs.findCutoff("u1").isEmpty());
        Instant a = Instant.parse("2026-10-02T10:00:00.123Z");
        cutoffs.setCutoff("u1", a);
        assertEquals(a, cutoffs.findCutoff("u1").orElseThrow());
        cutoffs.setCutoff("u1", a.plusSeconds(30));
        assertEquals(a.plusSeconds(30), cutoffs.findCutoff("u1").orElseThrow());
        assertTrue(cutoffs.findCutoff("u2").isEmpty());
    }
}
