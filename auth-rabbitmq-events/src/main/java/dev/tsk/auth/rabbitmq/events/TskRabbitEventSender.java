package dev.tsk.auth.rabbitmq.events;

import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.events.TskEventSender;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageBuilder;
import org.springframework.amqp.core.MessageDeliveryMode;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.amqp.rabbit.core.RabbitTemplate;

import java.nio.charset.StandardCharsets;

/**
 * {@link TskEventSender} for RabbitMQ: one persistent JSON message per event on a topic exchange, with the event type
 * as routing key, so a queue can bind to all events ({@code #}) or only some (for example {@code LOGIN_FAILURE}).
 * The message id is the event id and the {@code key} header the user id.
 */
public class TskRabbitEventSender implements TskEventSender {

    static final String KEY_HEADER = "key";

    private final RabbitTemplate rabbit;
    private final String         exchange;

    public TskRabbitEventSender(RabbitTemplate rabbit, String exchange) {
        this.rabbit   = rabbit;
        this.exchange = exchange;
    }

    @Override
    public String name() {
        return "rabbitmq";
    }

    @Override
    public void send(TskAuthEventMessage message, String json) {
        Message amqp = MessageBuilder.withBody(json.getBytes(StandardCharsets.UTF_8))
                .setContentType(MessageProperties.CONTENT_TYPE_JSON)
                .setContentEncoding(StandardCharsets.UTF_8.name())
                .setDeliveryMode(MessageDeliveryMode.PERSISTENT)
                .setMessageId(message.eventId())
                .setHeader(KEY_HEADER, TskAuthEventMessage.keyOf(message))
                .build();
        rabbit.send(exchange, message.eventType(), amqp);
    }
}
