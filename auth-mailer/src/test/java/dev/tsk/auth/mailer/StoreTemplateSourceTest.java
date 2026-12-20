package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.mailer.template.StoreTemplateSource;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class StoreTemplateSourceTest {

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:00:00Z"));
    private final Fixtures.MemoryTemplateStore store = new Fixtures.MemoryTemplateStore();

    private void publish(String key, String subject) {
        store.saveDraft(key, subject, "<p>x</p>", null, "o", clock.instant());
        store.publish(key, store.findDraft(key).orElseThrow().getVersion(), "o", clock.instant());
    }

    @Test
    void servesOnlyPublishedTemplates() {
        StoreTemplateSource source = new StoreTemplateSource(store, clock);
        store.saveDraft("K", "draft only", "<p>x</p>", null, "o", clock.instant());
        assertThat(source.find("K")).isEmpty();
        publish("K", "live");
        source.invalidate("K");
        assertThat(source.find("K").orElseThrow().subject()).isEqualTo("live");
    }

    @Test
    void cachesBrieflyAndRefreshesAfterTheTtlOrAnInvalidate() {
        EmailTemplateStore counting = mock(EmailTemplateStore.class);
        EmailTemplateRecord r = new EmailTemplateRecord();
        r.setKey("K"); r.setSubject("s"); r.setHtml("<p>x</p>");
        when(counting.findPublished("K")).thenReturn(Optional.of(r));
        StoreTemplateSource source = new StoreTemplateSource(counting, clock);

        source.find("K"); source.find("K"); source.find("K");
        verify(counting, times(1)).findPublished("K");

        clock.advance(Duration.ofSeconds(16));
        source.find("K");
        verify(counting, times(2)).findPublished("K");

        source.invalidate("K");
        source.find("K");
        verify(counting, times(3)).findPublished("K");
    }

    @Test
    void aStoreOutageFallsThroughInsteadOfFailingMail() {
        EmailTemplateStore down = mock(EmailTemplateStore.class);
        when(down.findPublished("K")).thenThrow(new IllegalStateException("db down"));
        assertThat(new StoreTemplateSource(down, clock).find("K")).isEmpty();
    }

    @Test
    void aStaleCopyIsKeptWhileTheStoreIsDown() {
        EmailTemplateStore flaky = mock(EmailTemplateStore.class);
        EmailTemplateRecord r = new EmailTemplateRecord();
        r.setKey("K"); r.setSubject("s"); r.setHtml("<p>x</p>");
        when(flaky.findPublished("K")).thenReturn(Optional.of(r)).thenThrow(new IllegalStateException("db down"));
        StoreTemplateSource source = new StoreTemplateSource(flaky, clock);
        assertThat(source.find("K")).isPresent();
        clock.advance(Duration.ofSeconds(20));
        assertThat(source.find("K")).isPresent();
    }

    @Test
    void anUnreadableRowAndAnUnsafeKeyAreIgnored() {
        EmailTemplateStore s = mock(EmailTemplateStore.class);
        EmailTemplateRecord blank = new EmailTemplateRecord();
        blank.setKey("K"); blank.setSubject(" ");
        when(s.findPublished("K")).thenReturn(Optional.of(blank));
        StoreTemplateSource source = new StoreTemplateSource(s, clock);
        assertThat(source.find("K")).isEmpty();
        assertThat(source.find("../K")).isEmpty();
        assertThat(source.find(null)).isEmpty();
    }
}
