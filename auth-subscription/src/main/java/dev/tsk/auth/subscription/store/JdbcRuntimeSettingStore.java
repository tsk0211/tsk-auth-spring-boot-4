package dev.tsk.auth.subscription.store;

import dev.tsk.auth.core.port.RuntimeSettingStore;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.util.Optional;

import static dev.tsk.auth.subscription.store.JdbcPlanStore.ts;

/** {@link RuntimeSettingStore} on the {@code tsk_auth_runtime_setting} table (migration V22). */
public class JdbcRuntimeSettingStore implements RuntimeSettingStore {

    private final JdbcTemplate jdbc;

    public JdbcRuntimeSettingStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<String> get(String key) {
        return jdbc.queryForList("SELECT setting_value FROM tsk_auth_runtime_setting WHERE setting_key = ?", String.class, key)
                .stream().findFirst();
    }

    @Override
    public void put(String key, String value, String actor) {
        int n = jdbc.update("UPDATE tsk_auth_runtime_setting SET setting_value = ?, updated_by = ?, updated_at = ? WHERE setting_key = ?",
                value, actor, ts(Instant.now()), key);
        if (n > 0) return;
        try {
            jdbc.update("INSERT INTO tsk_auth_runtime_setting (setting_key, setting_value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
                    key, value, actor, ts(Instant.now()));
        } catch (org.springframework.dao.DuplicateKeyException e) {
            jdbc.update("UPDATE tsk_auth_runtime_setting SET setting_value = ?, updated_by = ?, updated_at = ? WHERE setting_key = ?",
                    value, actor, ts(Instant.now()), key);
        }
    }
}
