package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.core.bloom.BloomConfig;
import dev.tsk.auth.core.bloom.BloomFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

import java.util.Arrays;
import java.util.List;

/**
 * A Bloom filter kept in one Redis bitmap, so every instance shares it and it survives a restart.
 *
 * <p>All k bits of an item are set (or tested) by one Lua script, so a concurrent reader never sees half an item. The key
 * contains the filter's size and k: changing either starts a fresh, empty filter (which the start-up warm-up fills) instead
 * of misreading bits that were laid out for another size.
 *
 * <p>Fails safe: when Redis cannot be reached, {@link #mightContain} answers "maybe" (so the database decides) and
 * {@link #add} only logs; a cache outage must not turn into wrong answers or failed sign-ups.
 */
public class RedisBloomFilter implements BloomFilter {

    private static final Logger log = LoggerFactory.getLogger(RedisBloomFilter.class);
    private static final String PREFIX = "tsk:auth:bloom:";

    private static final RedisScript<Long> ADD = new DefaultRedisScript<>(
            "for i, position in ipairs(ARGV) do redis.call('SETBIT', KEYS[1], position, 1) end return 1", Long.class);
    private static final RedisScript<Long> TEST = new DefaultRedisScript<>(
            "for i, position in ipairs(ARGV) do if redis.call('GETBIT', KEYS[1], position) == 0 then return 0 end end return 1", Long.class);

    private final StringRedisTemplate redis;
    private final BloomConfig config;
    private final String key;

    public RedisBloomFilter(StringRedisTemplate redis, String name, BloomConfig config) {
        this.redis = redis;
        this.config = config;
        this.key = PREFIX + name + ":" + config.bits() + ":" + config.hashes();
    }

    @Override
    public void add(String item) {
        try {
            redis.execute(ADD, List.of(key), arguments(item));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/bloom] Redis add failed, the filter may miss this item: {}", e.getClass().getSimpleName());
        }
    }

    @Override
    public boolean mightContain(String item) {
        try {
            Long result = redis.execute(TEST, List.of(key), arguments(item));
            return result == null || result == 1L;
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/bloom] Redis test failed, answering 'maybe' so the database decides: {}", e.getClass().getSimpleName());
            return true;
        }
    }

    private Object[] arguments(String item) {
        return Arrays.stream(config.positions(item)).mapToObj(Long::toString).toArray();
    }

    @Override
    public String describe() {
        return "redis(key=" + key + ")";
    }
}
