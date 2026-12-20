package dev.tsk.auth.subscription.store;

import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class JdbcUsageStoreTest {

    private static final Instant P1 = Instant.parse("2026-12-01T00:00:00Z");
    private static final Instant P2 = Instant.parse("2027-01-01T00:00:00Z");

    private final SubscriptionDb db = new SubscriptionDb();
    private final JdbcUsageStore store = new JdbcUsageStore(db.jdbc);

    @Test
    void countersStartAtZeroAddUpAndAreKeptPerPeriod() {
        assertThat(store.get("u1", "calls", P1)).isZero();
        assertThat(store.add("u1", "calls", P1, 2)).isEqualTo(2);
        assertThat(store.add("u1", "calls", P1, 3)).isEqualTo(5);
        assertThat(store.add("u1", "calls", P1, -1)).isEqualTo(4);
        assertThat(store.add("u1", "calls", P2, 1)).isEqualTo(1);
        store.add("u1", "exports", P1, 7);

        assertThat(store.get("u1", "calls", P1)).isEqualTo(4);
        assertThat(store.all("u1", P1)).containsExactly(java.util.Map.entry("calls", 4L), java.util.Map.entry("exports", 7L));
        assertThat(store.all("u2", P1)).isEmpty();
    }

    @Test
    void aRaceOnTheFirstAddStillCountsBoth() {
        AtomicBoolean raced = new AtomicBoolean();
        JdbcTemplate racing = new JdbcTemplate(db.dataSource) {
            @Override
            public int update(String sql, Object... args) {
                if (sql.startsWith("INSERT") && raced.compareAndSet(false, true)) {
                    super.update(sql, args);   // another instance inserted first
                    throw new DuplicateKeyException("taken");
                }
                return super.update(sql, args);
            }
        };

        assertThat(new JdbcUsageStore(racing).add("u1", "calls", P1, 2)).isEqualTo(4);
    }
}
