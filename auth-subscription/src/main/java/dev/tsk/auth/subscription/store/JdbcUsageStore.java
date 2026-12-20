package dev.tsk.auth.subscription.store;

import dev.tsk.auth.core.port.UsageStore;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import static dev.tsk.auth.subscription.store.JdbcPlanStore.ts;

/**
 * {@link UsageStore} on the {@code tsk_auth_usage} table (migration V24). Each add is one atomic
 * {@code UPDATE ... SET used = used + ?}, so concurrent requests never lose a count; the first add of a period inserts the row.
 */
public class JdbcUsageStore implements UsageStore {

    private static final String WHERE = " WHERE user_id = ? AND quota_key = ? AND period_start = ?";

    private final JdbcTemplate jdbc;

    public JdbcUsageStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public long add(String userId, String key, Instant periodStart, long amount) {
        if (increment(userId, key, periodStart, amount) == 0) {
            try {
                jdbc.update("INSERT INTO tsk_auth_usage (user_id, quota_key, period_start, used, updated_at) VALUES (?, ?, ?, ?, ?)",
                        userId, key, ts(periodStart), amount, ts(Instant.now()));
                return amount;
            } catch (DuplicateKeyException e) {
                increment(userId, key, periodStart, amount);
            }
        }
        return get(userId, key, periodStart);
    }

    @Override
    public long get(String userId, String key, Instant periodStart) {
        return jdbc.queryForList("SELECT used FROM tsk_auth_usage" + WHERE, Long.class, userId, key, ts(periodStart)).stream()
                .findFirst().orElse(0L);
    }

    @Override
    public Map<String, Long> all(String userId, Instant periodStart) {
        Map<String, Long> out = new LinkedHashMap<>();
        jdbc.query("SELECT quota_key, used FROM tsk_auth_usage WHERE user_id = ? AND period_start = ? ORDER BY quota_key",
                rs -> { out.put(rs.getString("quota_key"), rs.getLong("used")); }, userId, ts(periodStart));
        return out;
    }

    private int increment(String userId, String key, Instant periodStart, long amount) {
        return jdbc.update("UPDATE tsk_auth_usage SET used = used + ?, updated_at = ?" + WHERE, amount, ts(Instant.now()), userId, key,
                ts(periodStart));
    }
}
