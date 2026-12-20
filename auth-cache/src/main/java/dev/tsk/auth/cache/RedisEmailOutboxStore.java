package dev.tsk.auth.cache;

import dev.tsk.email.outbox.BounceType;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.OutboxEntry;
import dev.tsk.email.outbox.OutboxStatus;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The email outbox in Redis ({@code tsk.email.outbox.store=redis}). Every change is one Lua script, so it is atomic and
 * two workers never claim the same entry.
 *
 * <ul>
 *   <li>{@code tsk:{email-outbox}:e:ID} — a hash with the entry's fields (times as epoch milliseconds).</li>
 *   <li>{@code tsk:{email-outbox}:due} — a sorted set of waiting and in-flight entries, scored by when they next need a
 *       worker (the next attempt, or the end of the lease).</li>
 *   <li>{@code tsk:{email-outbox}:dead} and {@code :sent} — finished entries scored by when they finished, for listing
 *       and purging.</li>
 * </ul>
 * The braces put every key in one Redis Cluster slot, which the scripts need.
 *
 * <p>Redis keeps this only as durably as it is configured to (AOF or RDB). Without persistence a Redis restart loses
 * waiting mail, as the in-memory store does.
 */
public class RedisEmailOutboxStore implements EmailOutboxStore {

    static final String PREFIX = "tsk:{email-outbox}:";
    static final String DUE = PREFIX + "due";
    static final String DEAD = PREFIX + "dead";
    static final String SENT = PREFIX + "sent";

    private static final String ADD = """
            if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
            redis.call('HSET', KEYS[1], unpack(ARGV, 3))
            redis.call('ZADD', KEYS[2], ARGV[2], ARGV[1])
            return 1
            """;

    /** ARGV: now, limit, leaseUntil, prefix. */
    private static final String CLAIM = """
            local ids = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[2]))
            for _, id in ipairs(ids) do
              redis.call('ZADD', KEYS[1], ARGV[3], id)
              redis.call('HSET', ARGV[4] .. 'e:' .. id, 'status', 'SENDING', 'leaseUntil', ARGV[3], 'updatedAt', ARGV[1])
            end
            return ids
            """;

    /** KEYS: hash, due, dead, sent. ARGV: id, lease, now, outcome (SENT|PENDING|DEAD), attempts, next, error. */
    private static final String FINISH_ATTEMPT = """
            if redis.call('HGET', KEYS[1], 'status') ~= 'SENDING' or redis.call('HGET', KEYS[1], 'leaseUntil') ~= ARGV[2] then
              return 0
            end
            redis.call('HDEL', KEYS[1], 'leaseUntil')
            redis.call('HSET', KEYS[1], 'status', ARGV[4], 'updatedAt', ARGV[3])
            if ARGV[4] == 'SENT' then
              redis.call('HDEL', KEYS[1], 'payload')
              redis.call('ZREM', KEYS[2], ARGV[1])
              redis.call('ZADD', KEYS[4], ARGV[3], ARGV[1])
            elseif ARGV[4] == 'PENDING' then
              redis.call('HSET', KEYS[1], 'attempts', ARGV[5], 'nextAttemptAt', ARGV[6], 'lastError', ARGV[7])
              redis.call('ZADD', KEYS[2], ARGV[6], ARGV[1])
            else
              redis.call('HSET', KEYS[1], 'attempts', ARGV[5], 'lastError', ARGV[7])
              redis.call('ZREM', KEYS[2], ARGV[1])
              redis.call('ZADD', KEYS[3], ARGV[3], ARGV[1])
            end
            return 1
            """;

    /** KEYS: hash, due, dead. ARGV: id, type, reason, now. */
    private static final String BOUNCE = """
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            redis.call('HSET', KEYS[1], 'bounceType', ARGV[2], 'bounceReason', ARGV[3], 'updatedAt', ARGV[4])
            local status = redis.call('HGET', KEYS[1], 'status')
            if ARGV[2] == 'HARD' and (status == 'PENDING' or status == 'SENDING') then
              redis.call('HDEL', KEYS[1], 'leaseUntil')
              redis.call('HSET', KEYS[1], 'status', 'DEAD', 'lastError', 'bounce:HARD')
              redis.call('ZREM', KEYS[2], ARGV[1])
              redis.call('ZADD', KEYS[3], ARGV[4], ARGV[1])
            end
            return 1
            """;

    /** KEYS: hash, due, dead. ARGV: id, now. */
    private static final String REQUEUE = """
            if redis.call('HGET', KEYS[1], 'status') ~= 'DEAD' or redis.call('HEXISTS', KEYS[1], 'payload') == 0 then
              return 0
            end
            redis.call('HSET', KEYS[1], 'status', 'PENDING', 'attempts', '0', 'nextAttemptAt', ARGV[2], 'updatedAt', ARGV[2])
            redis.call('ZREM', KEYS[3], ARGV[1])
            redis.call('ZADD', KEYS[2], ARGV[2], ARGV[1])
            return 1
            """;

    /** KEYS: sent, dead. ARGV: cutoff (exclusive), prefix. */
    private static final String PURGE = """
            local n = 0
            for _, set in ipairs(KEYS) do
              local ids = redis.call('ZRANGEBYSCORE', set, '-inf', '(' .. ARGV[1])
              for _, id in ipairs(ids) do redis.call('DEL', ARGV[2] .. 'e:' .. id) end
              n = n + redis.call('ZREMRANGEBYSCORE', set, '-inf', '(' .. ARGV[1])
            end
            return n
            """;

    private static final RedisScript<Long> ADD_SCRIPT = new DefaultRedisScript<>(ADD, Long.class);
    @SuppressWarnings({"unchecked", "rawtypes"})
    private static final RedisScript<List<String>> CLAIM_SCRIPT = new DefaultRedisScript(CLAIM, List.class);
    private static final RedisScript<Long> FINISH_SCRIPT = new DefaultRedisScript<>(FINISH_ATTEMPT, Long.class);
    private static final RedisScript<Long> BOUNCE_SCRIPT = new DefaultRedisScript<>(BOUNCE, Long.class);
    private static final RedisScript<Long> REQUEUE_SCRIPT = new DefaultRedisScript<>(REQUEUE, Long.class);
    private static final RedisScript<Long> PURGE_SCRIPT = new DefaultRedisScript<>(PURGE, Long.class);

    private final StringRedisTemplate redis;

    public RedisEmailOutboxStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    private static String key(String id) {
        return PREFIX + "e:" + id;
    }

    private static String ms(Instant i) {
        return Long.toString(i.toEpochMilli());
    }

    @Override
    public boolean add(OutboxEntry e) {
        List<String> args = new ArrayList<>(List.of(e.id(), ms(e.nextAttemptAt())));
        put(args, "status", e.status().name());
        put(args, "payload", e.payload());
        put(args, "type", e.type());
        put(args, "subject", e.subject());
        put(args, "maskedRecipient", e.maskedRecipient());
        put(args, "attempts", Integer.toString(e.attempts()));
        put(args, "nextAttemptAt", ms(e.nextAttemptAt()));
        put(args, "lastError", OutboxEntry.clip(e.lastError()));
        put(args, "createdAt", ms(e.createdAt()));
        put(args, "updatedAt", ms(e.updatedAt()));
        Long ok = redis.execute(ADD_SCRIPT, List.of(key(e.id()), DUE), args.toArray());
        return ok != null && ok == 1;
    }

    private static void put(List<String> args, String field, String value) {
        if (value != null) {
            args.add(field);
            args.add(value);
        }
    }

    @Override
    public List<OutboxEntry> claimDue(Instant now, int limit, Duration lease) {
        List<String> ids = redis.execute(CLAIM_SCRIPT, List.of(DUE), ms(now), Integer.toString(limit), ms(now.plus(lease)), PREFIX);
        if (ids == null || ids.isEmpty()) return List.of();
        List<OutboxEntry> claimed = new ArrayList<>(ids.size());
        for (String id : ids) find(id).ifPresent(claimed::add);
        return claimed;
    }

    private boolean finish(String id, Instant lease, Instant now, OutboxStatus outcome, int attempts, Instant next, String error) {
        Long ok = redis.execute(FINISH_SCRIPT, List.of(key(id), DUE, DEAD, SENT), id, ms(lease), ms(now), outcome.name(),
                Integer.toString(attempts), next == null ? "" : ms(next), error == null ? "" : OutboxEntry.clip(error));
        return ok != null && ok == 1;
    }

    @Override
    public boolean markSent(String id, Instant leaseUntil, Instant now) {
        return finish(id, leaseUntil, now, OutboxStatus.SENT, 0, null, null);
    }

    @Override
    public boolean markRetry(String id, Instant leaseUntil, int attempts, Instant nextAttemptAt, String error, Instant now) {
        return finish(id, leaseUntil, now, OutboxStatus.PENDING, attempts, nextAttemptAt, error);
    }

    @Override
    public boolean markDead(String id, Instant leaseUntil, int attempts, String error, Instant now) {
        return finish(id, leaseUntil, now, OutboxStatus.DEAD, attempts, null, error);
    }

    @Override
    public boolean recordBounce(String id, BounceType type, String reason, Instant now) {
        Long ok = redis.execute(BOUNCE_SCRIPT, List.of(key(id), DUE, DEAD), id, type.name(),
                reason == null ? "" : OutboxEntry.clip(reason), ms(now));
        return ok != null && ok == 1;
    }

    @Override
    public Optional<OutboxEntry> find(String id) {
        Map<Object, Object> h = redis.opsForHash().entries(key(id));
        if (h == null || h.isEmpty()) return Optional.empty();
        return Optional.of(toEntry(id, h));
    }

    @Override
    public List<OutboxEntry> findDead(int limit) {
        Set<String> ids = redis.opsForZSet().reverseRange(DEAD, 0, limit - 1L);
        if (ids == null) return List.of();
        List<OutboxEntry> out = new ArrayList<>(ids.size());
        for (String id : ids) find(id).ifPresent(out::add);
        return out;
    }

    @Override
    public boolean requeue(String id, Instant now) {
        Long ok = redis.execute(REQUEUE_SCRIPT, List.of(key(id), DUE, DEAD), id, ms(now));
        return ok != null && ok == 1;
    }

    @Override
    public long purgeFinishedBefore(Instant cutoff) {
        Long n = redis.execute(PURGE_SCRIPT, List.of(SENT, DEAD), ms(cutoff), PREFIX);
        return n == null ? 0 : n;
    }

    @Override
    public long countWaiting() {
        Long n = redis.opsForZSet().zCard(DUE);
        return n == null ? -1 : n;
    }

    private static OutboxEntry toEntry(String id, Map<Object, Object> h) {
        String bounce = str(h, "bounceType");
        return new OutboxEntry(id, OutboxStatus.valueOf(str(h, "status")), str(h, "payload"), str(h, "type"),
                str(h, "subject"), str(h, "maskedRecipient"), Integer.parseInt(h.getOrDefault("attempts", "0").toString()),
                time(h, "nextAttemptAt"), time(h, "leaseUntil"), str(h, "lastError"),
                bounce == null ? null : BounceType.valueOf(bounce), str(h, "bounceReason"),
                time(h, "createdAt"), time(h, "updatedAt"));
    }

    private static String str(Map<Object, Object> h, String field) {
        Object v = h.get(field);
        return v == null || v.toString().isEmpty() ? null : v.toString();
    }

    private static Instant time(Map<Object, Object> h, String field) {
        String v = str(h, field);
        return v == null ? null : Instant.ofEpochMilli(Long.parseLong(v));
    }
}
