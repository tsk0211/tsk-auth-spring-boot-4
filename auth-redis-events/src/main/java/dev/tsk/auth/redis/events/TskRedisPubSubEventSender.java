package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.events.TskEventSender;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * {@link TskEventSender} for Redis Pub/Sub: publishes each event on a channel. Delivery is best effort, as Pub/Sub
 * is: only subscribers connected at that moment get the event, and nothing is kept. Use Redis Streams or Kafka when
 * events must not be lost.
 */
public class TskRedisPubSubEventSender implements TskEventSender {

    private final StringRedisTemplate redis;
    private final String              channel;

    public TskRedisPubSubEventSender(StringRedisTemplate redis, String channel) {
        this.redis   = redis;
        this.channel = channel;
    }

    @Override
    public String name() {
        return "redis-pubsub";
    }

    @Override
    public void send(TskAuthEventMessage message, String json) {
        redis.convertAndSend(channel, json);
    }
}
