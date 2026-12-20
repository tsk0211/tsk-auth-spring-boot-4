package dev.tsk.auth.events;

/**
 * Port for consumers of auth events. Every broker's listener reads the message and hands it to all handlers through
 * {@link TskAuthEventDispatcher}, so a handler works the same over Kafka, Redis or RabbitMQ.
 *
 * Throw to have the broker retry the event where it can (Kafka retry topics, RabbitMQ dead-letter queue, Redis
 * Streams pending entries). Handlers should be idempotent on {@link TskAuthEventMessage#eventId()}.
 */
public interface TskAuthEventHandler {

    void handle(TskAuthEventMessage event);
}
