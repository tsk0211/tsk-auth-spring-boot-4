package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.stream.Consumer;
import org.springframework.data.redis.connection.stream.MapRecord;
import org.springframework.data.redis.connection.stream.ReadOffset;
import org.springframework.data.redis.connection.stream.StreamOffset;
import org.springframework.data.redis.connection.stream.StreamReadOptions;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.stream.StreamMessageListenerContainer;
import org.springframework.data.redis.stream.StreamMessageListenerContainer.StreamMessageListenerContainerOptions;
import org.springframework.data.redis.stream.StreamMessageListenerContainer.StreamReadRequest;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Reads events from the Redis Stream as a member of a consumer group and hands them to the
 * {@link TskAuthEventDispatcher}. Each group gets every event once; instances that share the group share the work.
 *
 * An entry is acknowledged only after it was processed. One that fails stays pending and is tried again when this
 * consumer (same group and consumer name) starts next; {@code XPENDING} shows what is waiting.
 */
public class TskRedisStreamEventListener implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(TskRedisStreamEventListener.class);
    private static final int PENDING_BATCH = 100;

    private final StringRedisTemplate    redis;
    private final TskAuthEventDispatcher dispatcher;
    private final String                 streamKey;
    private final Consumer               consumer;

    private StreamMessageListenerContainer<String, MapRecord<String, String, String>> container;
    private volatile boolean running;

    public TskRedisStreamEventListener(StringRedisTemplate redis, TskAuthEventDispatcher dispatcher,
                                       String streamKey, String group, String consumerName) {
        this.redis      = redis;
        this.dispatcher = dispatcher;
        this.streamKey  = streamKey;
        this.consumer   = Consumer.from(group, consumerName);
    }

    @Override
    public void start() {
        if (running) return;
        RedisConnectionFactory factory = redis.getConnectionFactory();
        if (factory == null) {
            log.warn("[tsk-auth/redis-stream] The Redis template has no connection factory; events are not consumed.");
            return;
        }
        createGroupIfMissing();
        retryPending();
        container = StreamMessageListenerContainer.create(factory,
                StreamMessageListenerContainerOptions.builder().pollTimeout(Duration.ofSeconds(1)).build());
        container.register(StreamReadRequest.builder(StreamOffset.create(streamKey, ReadOffset.lastConsumed()))
                .consumer(consumer)
                .autoAcknowledge(false)
                .cancelOnError(error -> false)
                .errorHandler(error -> log.error("[tsk-auth/redis-stream] Reading {} failed: {}",
                        streamKey, error.getMessage()))
                .build(), this::process);
        container.start();
        running = true;
    }

    @Override
    public void stop() {
        if (container != null) container.stop();
        running = false;
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    /** Processes one entry and acknowledges it; a failure leaves it pending. */
    void process(MapRecord<String, String, String> entry) {
        String json = entry.getValue().get(TskRedisStreamEventSender.EVENT_FIELD);
        try {
            if (json != null) dispatcher.dispatch(json);
            redis.opsForStream().acknowledge(streamKey, consumer.getGroup(), entry.getId());
        } catch (RuntimeException e) {
            log.error("[tsk-auth/redis-stream] Entry {} stays pending: {}", entry.getId(), e.getMessage(), e);
        }
    }

    /** Entries this consumer read earlier but never acknowledged (it failed, or the app stopped first). */
    private void retryPending() {
        List<MapRecord<String, Object, Object>> pending = redis.opsForStream().read(consumer,
                StreamReadOptions.empty().count(PENDING_BATCH), StreamOffset.create(streamKey, ReadOffset.from("0")));
        if (pending == null) return;
        for (MapRecord<String, Object, Object> entry : pending) {
            process(entry.mapEntries(e -> Map.entry(String.valueOf(e.getKey()), String.valueOf(e.getValue()))));
        }
    }

    private void createGroupIfMissing() {
        byte[] key = streamKey.getBytes(StandardCharsets.UTF_8);
        try {
            redis.execute((RedisCallback<String>) connection -> connection.streamCommands()
                    .xGroupCreate(key, consumer.getGroup(), ReadOffset.from("0"), true));
        } catch (RuntimeException e) {
            if (!isBusyGroup(e)) throw e;   // the group exists already — that is fine
        }
    }

    private static boolean isBusyGroup(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t.getMessage() != null && t.getMessage().contains("BUSYGROUP")) return true;
        }
        return false;
    }
}
