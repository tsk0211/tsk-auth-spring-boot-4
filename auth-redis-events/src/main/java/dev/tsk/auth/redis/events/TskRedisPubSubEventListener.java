package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;

import java.nio.charset.StandardCharsets;

/**
 * Reads events from the Redis Pub/Sub channel and hands them to the {@link TskAuthEventDispatcher}. Pub/Sub cannot
 * redeliver, so an event that fails is logged and dropped.
 */
public class TskRedisPubSubEventListener implements MessageListener {

    private static final Logger log = LoggerFactory.getLogger(TskRedisPubSubEventListener.class);

    private final TskAuthEventDispatcher dispatcher;

    public TskRedisPubSubEventListener(TskAuthEventDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @Override
    public void onMessage(Message message, byte[] pattern) {
        try {
            dispatcher.dispatch(new String(message.getBody(), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            log.error("[tsk-auth/redis-pubsub] Dropped an event that could not be processed: {}", e.getMessage(), e);
        }
    }
}
