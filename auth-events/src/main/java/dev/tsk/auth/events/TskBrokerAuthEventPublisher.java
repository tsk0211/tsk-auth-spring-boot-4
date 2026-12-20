package dev.tsk.auth.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.port.AuthEventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;

/**
 * {@link AuthEventPublisher} that sends every auth event to a message broker through a {@link TskEventSender}.
 * Builds the {@link TskAuthEventMessage}, writes it as JSON and hands it to the sender. Failures are logged and never
 * reach the caller: the auth flow must not fail because a broker is unavailable.
 */
public class TskBrokerAuthEventPublisher implements AuthEventPublisher {

    private static final Logger log = LoggerFactory.getLogger(TskBrokerAuthEventPublisher.class);

    private final TskEventSender sender;
    private final ObjectMapper   objectMapper;
    private final String         source;

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private IdAssigner ids = IdAssigner.withDefaults();

    public TskBrokerAuthEventPublisher(TskEventSender sender, ObjectMapper objectMapper, String source) {
        this.sender       = sender;
        this.objectMapper = objectMapper;
        this.source       = source;
    }

    @Autowired(required = false)
    public void setIds(IdAssigner ids) {
        this.ids = ids;
    }

    /** The broker this publisher sends to. */
    public TskEventSender sender() {
        return sender;
    }

    @Override
    public void publish(AuthEvent event) {
        if (event == null) return;

        TskAuthEventMessage message = TskAuthEventMessage.from(event, source, ids.generator().generate(IdSpecs.EVENT));

        String json;
        try {
            json = objectMapper.writeValueAsString(message);
        } catch (Exception e) {
            log.error("[tsk-auth/{}] Failed to serialize event {}: {}", sender.name(), event.type(), e.getMessage());
            return;
        }

        try {
            sender.send(message, json);
        } catch (Exception e) {
            // A sender can fail at once (for example a full buffer or a refused connection). Never let it reach the
            // caller.
            log.error("[tsk-auth/{}] Failed to send {} event (key={}): {}", sender.name(), event.type(),
                    TskAuthEventMessage.keyOf(message), e.getMessage());
        }
    }
}
