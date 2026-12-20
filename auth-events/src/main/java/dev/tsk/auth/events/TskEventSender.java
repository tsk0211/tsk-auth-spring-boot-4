package dev.tsk.auth.events;

/**
 * Port to a message broker: sends one auth event, already written as JSON. Kafka, Redis Streams, Redis Pub/Sub and
 * RabbitMQ ship as implementations; register your own bean to use another broker behind the same
 * {@link TskBrokerAuthEventPublisher}.
 */
public interface TskEventSender {

    /** A short name for logs, such as {@code kafka} or {@code redis-stream}. */
    String name();

    /**
     * Sends the event. May throw: the publisher catches every failure, so an unavailable broker never breaks a
     * sign-in or any other auth flow.
     *
     * @param message the event, for the key, type or id a broker needs
     * @param json    the event written as JSON, the body to send
     */
    void send(TskAuthEventMessage message, String json);
}
