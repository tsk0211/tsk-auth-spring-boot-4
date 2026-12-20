package dev.tsk.auth.rabbitmq.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.events.TskEventDeliveryException;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageBuilder;
import org.springframework.amqp.core.MessageDeliveryMode;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.amqp.rabbit.core.RabbitTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class TskRabbitEventSenderAndListenerTest {

    private static final TskAuthEventMessage EVENT = new TskAuthEventMessage("evt-1", "LOGIN_FAILURE", "user-42",
            "User", Instant.parse("2026-12-18T10:00:00Z"), "tsk-auth:test", "1.0", Map.of());

    @Test
    void eachEventIsAPersistentJsonMessageRoutedByItsType() {
        RabbitTemplate rabbit = mock(RabbitTemplate.class);
        TskRabbitEventSender sender = new TskRabbitEventSender(rabbit, "tsk.auth.events");

        sender.send(EVENT, "{json}");

        ArgumentCaptor<Message> sent = ArgumentCaptor.forClass(Message.class);
        verify(rabbit).send(eq("tsk.auth.events"), eq("LOGIN_FAILURE"), sent.capture());
        MessageProperties props = sent.getValue().getMessageProperties();
        assertThat(new String(sent.getValue().getBody(), StandardCharsets.UTF_8)).isEqualTo("{json}");
        assertThat(props.getContentType()).isEqualTo(MessageProperties.CONTENT_TYPE_JSON);
        assertThat(props.getDeliveryMode()).isEqualTo(MessageDeliveryMode.PERSISTENT);
        assertThat(props.getMessageId()).isEqualTo("evt-1");
        assertThat((String) props.getHeader("key")).isEqualTo("user-42");
        assertThat(sender.name()).isEqualTo("rabbitmq");
    }

    @Test
    void aMessageGoesToTheDispatcher() {
        TskAuthEventDispatcher dispatcher = mock(TskAuthEventDispatcher.class);

        new TskRabbitEventListener(dispatcher).onMessage(message("{json}"));

        verify(dispatcher).dispatch("{json}");
    }

    @Test
    void aFailedMessageIsRejectedToTheDeadLetterQueue() {
        TskAuthEventDispatcher dispatcher = mock(TskAuthEventDispatcher.class);
        doThrow(new TskEventDeliveryException("failed", null)).when(dispatcher).dispatch("bad");

        assertThatThrownBy(() -> new TskRabbitEventListener(dispatcher).onMessage(message("bad")))
                .isInstanceOf(AmqpRejectAndDontRequeueException.class);
    }

    private static Message message(String body) {
        return MessageBuilder.withBody(body.getBytes(StandardCharsets.UTF_8)).setMessageId("evt-1").build();
    }
}
