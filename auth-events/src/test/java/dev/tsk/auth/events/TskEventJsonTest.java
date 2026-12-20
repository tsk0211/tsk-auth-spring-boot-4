package dev.tsk.auth.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class TskEventJsonTest {

    @Test
    void theApplicationsMapperIsLeftAsItWas() throws Exception {
        ObjectMapper application = new ObjectMapper();

        ObjectMapper events = TskEventJson.forEvents(application);

        assertThat(events).isNotSameAs(application);
        assertThat(application.isEnabled(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)).isTrue();
        assertThat(application.getRegisteredModuleIds()).doesNotContain("jackson-datatype-jsr310");
        assertThat(events.writeValueAsString(Instant.parse("2026-12-18T10:00:00Z"))).isEqualTo("\"2026-12-18T10:00:00Z\"");
    }

    @Test
    void withoutAnApplicationMapperAFreshOneIsUsed() throws Exception {
        assertThat(TskEventJson.forEvents(null).writeValueAsString(Instant.EPOCH)).isEqualTo("\"1970-01-01T00:00:00Z\"");
    }
}
