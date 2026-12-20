package dev.tsk.auth.subscription.store;

import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class JdbcRuntimeSettingStoreTest {

    private final SubscriptionDb db = new SubscriptionDb();
    private final JdbcRuntimeSettingStore store = new JdbcRuntimeSettingStore(db.jdbc);

    @Test
    void aSettingIsAddedThenChangedInPlace() {
        assertThat(store.get("mode")).isEmpty();

        store.put("mode", "WARN", "owner");
        assertThat(store.get("mode")).contains("WARN");

        store.put("mode", "ENFORCE", "admin");
        assertThat(store.get("mode")).contains("ENFORCE");
        assertThat(db.jdbc.queryForObject("SELECT updated_by FROM tsk_auth_runtime_setting WHERE setting_key = 'mode'", String.class))
                .isEqualTo("admin");
        assertThat(db.jdbc.queryForObject("SELECT COUNT(*) FROM tsk_auth_runtime_setting", Integer.class)).isEqualTo(1);
    }

    @Test
    void aSettingInsertedByAnotherInstanceMeanwhileIsUpdatedInstead() {
        java.util.concurrent.atomic.AtomicBoolean raced = new java.util.concurrent.atomic.AtomicBoolean();
        org.springframework.jdbc.core.JdbcTemplate racing = new org.springframework.jdbc.core.JdbcTemplate(db.dataSource) {
            @Override
            public int update(String sql, Object... args) {
                if (sql.startsWith("INSERT") && raced.compareAndSet(false, true)) {
                    super.update(sql, args);
                    throw new org.springframework.dao.DuplicateKeyException("taken");
                }
                return super.update(sql, args);
            }
        };

        new JdbcRuntimeSettingStore(racing).put("mode", "OFF", "a");

        assertThat(store.get("mode")).contains("OFF");
    }
}
