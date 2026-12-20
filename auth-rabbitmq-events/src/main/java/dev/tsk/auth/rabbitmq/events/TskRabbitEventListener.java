package dev.tsk.auth.rabbitmq.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageListener;

import java.nio.charset.StandardCharsets;

/**
 * Reads events from the RabbitMQ queue and hands them to the {@link TskAuthEventDispatcher}. An event that fails is
 * rejected without requeueing, so RabbitMQ moves it to the dead-letter queue ({@code <queue>.dlq}) for inspection or
 * replay, as Kafka's dead-letter topic does.
 */
public class TskRabbitEventListener implements MessageListener {

    private static final Logger log = LoggerFactory.getLogger(TskRabbitEventListener.class);

    private final TskAuthEventDispatcher dispatcher;

    public TskRabbitEventListener(TskAuthEventDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @Override
    public void onMessage(Message message) {
        try {
            dispatcher.dispatch(new String(message.getBody(), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            log.error("[tsk-auth/rabbitmq] Event {} goes to the dead-letter queue: {}",
                    message.getMessageProperties().getMessageId(), e.getMessage(), e);
            throw new AmqpRejectAndDontRequeueException("Auth event could not be processed", e);
        }
    }
}
