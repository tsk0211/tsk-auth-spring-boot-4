package dev.tsk.auth.events;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.List;

/**
 * Reads an event a broker delivered and hands it to every {@link TskAuthEventHandler}. Each broker's listener calls
 * this, so all of them behave the same. A failure is thrown as {@link TskEventDeliveryException}, so brokers that can
 * retry will.
 */
public class TskAuthEventDispatcher {

    private final List<TskAuthEventHandler> handlers;
    private final ObjectMapper              objectMapper;

    public TskAuthEventDispatcher(List<TskAuthEventHandler> handlers, ObjectMapper objectMapper) {
        this.handlers     = handlers == null ? List.of() : List.copyOf(handlers);
        this.objectMapper = objectMapper;
    }

    public void dispatch(String json) {
        TskAuthEventMessage event;
        try {
            event = objectMapper.readValue(json, TskAuthEventMessage.class);
        } catch (JsonProcessingException | IllegalArgumentException e) {
            throw new TskEventDeliveryException("Unreadable auth event", e);
        }
        for (TskAuthEventHandler handler : handlers) {
            try {
                handler.handle(event);
            } catch (RuntimeException e) {
                throw new TskEventDeliveryException(handler.getClass().getSimpleName() + " failed for event "
                        + event.eventId() + " (" + event.eventType() + ")", e);
            }
        }
    }

    /** The handlers events are delivered to, in order. */
    public List<TskAuthEventHandler> handlers() {
        return handlers;
    }
}
