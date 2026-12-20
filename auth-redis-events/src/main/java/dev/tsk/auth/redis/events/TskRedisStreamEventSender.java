package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.events.TskEventSender;
import org.springframework.data.redis.connection.stream.StreamRecords;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.util.Map;

/**
 * {@link TskEventSender} for Redis Streams: one stream entry per event (fields {@code key} and {@code event}), so
 * events are kept and every consumer group reads each one, like a Kafka topic. The stream is trimmed to about
 * {@code maxLength} entries so it does not grow forever (0 keeps everything).
 */
public class TskRedisStreamEventSender implements TskEventSender {

    static final String KEY_FIELD   = "key";
    static final String EVENT_FIELD = "event";

    private final StringRedisTemplate redis;
    private final String              streamKey;
    private final long                maxLength;

    public TskRedisStreamEventSender(StringRedisTemplate redis, String streamKey, long maxLength) {
        this.redis     = redis;
        this.streamKey = streamKey;
        this.maxLength = maxLength;
    }

    @Override
    public String name() {
        return "redis-stream";
    }

    @Override
    public void send(TskAuthEventMessage message, String json) {
        redis.opsForStream().add(StreamRecords.string(Map.of(
                KEY_FIELD,   TskAuthEventMessage.keyOf(message),
                EVENT_FIELD, json)).withStreamKey(streamKey));
        if (maxLength > 0) {
            redis.opsForStream().trim(streamKey, maxLength, true);
        }
    }
}
