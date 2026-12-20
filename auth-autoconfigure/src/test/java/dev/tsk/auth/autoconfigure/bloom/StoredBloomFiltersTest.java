package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.core.bloom.BloomConfig;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The Redis and database filters keep the bits somewhere shared. Both must set and test exactly the positions the filter
 * maths names, and both must fail safe: when the store is unreachable the answer is "maybe", so the real lookup decides.
 */
class StoredBloomFiltersTest {

    private static final BloomConfig SIZE = new BloomConfig(1 << 20, 7);

    // ── Redis ─────────────────────────────────────────────────────────────────

    /** A tiny Redis that runs the two scripts' logic: a set of bit positions per key. */
    private static class FakeRedis {
        final Set<String> bits = new TreeSet<>();
        final StringRedisTemplate template = mock(StringRedisTemplate.class);
        String lastKey;

        @SuppressWarnings("unchecked")
        FakeRedis() {
            when(template.execute(any(RedisScript.class), anyList(), any(Object[].class))).thenAnswer(inv -> {
                RedisScript<Long> script = inv.getArgument(0);
                lastKey = String.valueOf(((List<?>) inv.getArgument(1)).get(0));
                Object[] positions = inv.getArguments().length > 3 ? varargs(inv.getArguments()) : (Object[]) inv.getArgument(2);
                boolean isAdd = script.getScriptAsString().contains("SETBIT");
                if (isAdd) {
                    for (Object p : positions) bits.add(lastKey + "#" + p);
                    return 1L;
                }
                for (Object p : positions) if (!bits.contains(lastKey + "#" + p)) return 0L;
                return 1L;
            });
        }

        private static Object[] varargs(Object[] all) {
            List<Object> rest = new ArrayList<>();
            for (int i = 2; i < all.length; i++) rest.add(all[i]);
            return rest.toArray();
        }
    }

    @Test
    void theRedisFilterSetsAndTestsTheNamedPositions() {
        FakeRedis redis = new FakeRedis();
        RedisBloomFilter filter = new RedisBloomFilter(redis.template, "usernames", SIZE);

        assertThat(filter.mightContain("alice")).isFalse();
        filter.add("alice");
        assertThat(filter.mightContain("alice")).isTrue();
        assertThat(filter.mightContain("bob")).isFalse();

        assertThat(redis.lastKey).isEqualTo("tsk:auth:bloom:usernames:1048576:7");   // the size is part of the key
        assertThat(redis.bits).hasSize((int) java.util.Arrays.stream(SIZE.positions("alice")).distinct().count());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aRedisOutageAnswersMaybeAndNeverThrows() {
        StringRedisTemplate template = mock(StringRedisTemplate.class);
        when(template.execute(any(RedisScript.class), anyList(), any(Object[].class)))
                .thenThrow(new RedisConnectionFailureException("down"));
        RedisBloomFilter filter = new RedisBloomFilter(template, "usernames", SIZE);

        filter.add("alice");                                   // logged, not thrown
        assertThat(filter.mightContain("alice")).isTrue();     // the database decides
    }

    @Test
    void resizingStartsAFreshRedisFilter() {
        FakeRedis redis = new FakeRedis();
        new RedisBloomFilter(redis.template, "usernames", SIZE).add("alice");

        RedisBloomFilter bigger = new RedisBloomFilter(redis.template, "usernames", new BloomConfig(1 << 21, 7));

        assertThat(bigger.mightContain("alice")).isFalse();    // a different key: nothing misread, the warm-up fills it
    }

    // ── database ──────────────────────────────────────────────────────────────

    @Test
    void theDatabaseFilterAsksForExactlyTheDistinctPositions() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        int distinct = (int) java.util.Arrays.stream(SIZE.positions("alice")).distinct().count();
        when(jdbc.queryForObject(anyString(), eq(Integer.class), any(Object[].class))).thenReturn(distinct);
        JdbcBloomFilter filter = new JdbcBloomFilter(jdbc, "usernames", SIZE);

        assertThat(filter.mightContain("alice")).isTrue();     // every bit was found

        when(jdbc.queryForObject(anyString(), eq(Integer.class), any(Object[].class))).thenReturn(distinct - 1);
        assertThat(filter.mightContain("alice")).isFalse();    // one bit missing: certainly never added
    }

    @Test
    void aDatabaseErrorAnswersMaybeAndNeverThrows() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
                .thenThrow(new DataAccessResourceFailureException("down"));
        when(jdbc.update(anyString(), any(Object[].class))).thenThrow(new DataAccessResourceFailureException("down"));
        JdbcBloomFilter filter = new JdbcBloomFilter(jdbc, "usernames", SIZE);

        filter.add("alice");
        assertThat(filter.mightContain("alice")).isTrue();
    }
}
