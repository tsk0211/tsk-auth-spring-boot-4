package dev.tsk.auth.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskAuthEventDispatcherTest {

    private final ObjectMapper mapper = TskEventJson.forEvents(new ObjectMapper());

    private String json(String eventId) throws Exception {
        return mapper.writeValueAsString(new TskAuthEventMessage(eventId, "LOGIN_SUCCESS", "user-42", "User",
                Instant.parse("2026-12-18T10:00:00Z"), "tsk-auth:test", "1.0", Map.of("success", true)));
    }

    @Test
    void everyHandlerGetsTheEventInOrder() throws Exception {
        List<String> seen = new ArrayList<>();
        TskAuthEventDispatcher dispatcher = new TskAuthEventDispatcher(List.of(
                e -> seen.add("first:" + e.eventId()),
                e -> seen.add("second:" + e.timestamp())), mapper);

        dispatcher.dispatch(json("evt-1"));

        assertThat(seen).containsExactly("first:evt-1", "second:2026-12-18T10:00:00Z");
        assertThat(dispatcher.handlers()).hasSize(2);
    }

    @Test
    void anUnreadableEventFailsSoTheBrokerCanRetryOrParkIt() {
        TskAuthEventDispatcher dispatcher = new TskAuthEventDispatcher(List.of(e -> { }), mapper);

        assertThatThrownBy(() -> dispatcher.dispatch("{not json"))
                .isInstanceOf(TskEventDeliveryException.class).hasMessageContaining("Unreadable");
    }

    @Test
    void aFailingHandlerFailsTheDelivery() {
        TskAuthEventDispatcher dispatcher = new TskAuthEventDispatcher(List.of(e -> {
            throw new IllegalStateException("database down");
        }), mapper);

        assertThatThrownBy(() -> dispatcher.dispatch(json("evt-2")))
                .isInstanceOf(TskEventDeliveryException.class)
                .hasMessageContaining("evt-2")
                .hasRootCauseMessage("database down");
    }

    @Test
    void withoutHandlersNothingHappens() throws Exception {
        TskAuthEventDispatcher dispatcher = new TskAuthEventDispatcher(null, mapper);

        dispatcher.dispatch(json("evt-3"));

        assertThat(dispatcher.handlers()).isEmpty();
    }
}
