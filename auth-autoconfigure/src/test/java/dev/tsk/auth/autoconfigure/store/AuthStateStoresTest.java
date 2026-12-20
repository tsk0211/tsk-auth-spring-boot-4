package dev.tsk.auth.autoconfigure.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthState;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Login state kept in the database or Redis: written as JSON, read back while live, and a bad row is simply missing. */
class AuthStateStoresTest {

    private final ObjectMapper json = new ObjectMapper().findAndRegisterModules()
            .configure(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private static AuthState state(String userId) {
        AuthState s = new AuthState();
        s.setUserId(userId);
        return s;
    }

    @SuppressWarnings("unchecked")
    private Optional<AuthState> readRow(JdbcAuthStateStore store, JdbcTemplate jdbc, String value, Instant expiresAt) throws Exception {
        ResultSet rs = mock(ResultSet.class);
        when(rs.getTimestamp("expires_at")).thenReturn(expiresAt == null ? null : Timestamp.from(expiresAt));
        when(rs.getString("state_value")).thenReturn(value);
        when(jdbc.query(anyString(), any(RowMapper.class), eq("k"))).thenAnswer(i -> {
            RowMapper<Optional<AuthState>> mapper = i.getArgument(1);
            return List.of(mapper.mapRow(rs, 0));
        });
        return store.get("k");
    }

    @Test
    void theDatabaseStoreReadsLiveRowsAndSkipsExpiredOrUnreadableOnes() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        JdbcAuthStateStore store = new JdbcAuthStateStore(jdbc, json);
        String row = json.writeValueAsString(state("u1"));

        assertThat(readRow(store, jdbc, row, Instant.now().plusSeconds(60))).hasValueSatisfying(s -> assertThat(s.getUserId()).isEqualTo("u1"));
        assertThat(readRow(store, jdbc, row, null)).isPresent();
        assertThat(readRow(store, jdbc, row, Instant.now().minusSeconds(1))).isEmpty();
        assertThat(readRow(store, jdbc, "{not json", Instant.now().plusSeconds(60))).isEmpty();
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDatabaseStoreTreatsAMissingRowOrAnOutageAsNoState() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        JdbcAuthStateStore store = new JdbcAuthStateStore(jdbc, json);
        when(jdbc.query(anyString(), any(RowMapper.class), eq("k"))).thenReturn(List.of());
        assertThat(store.get("k")).isEmpty();
        when(jdbc.query(anyString(), any(RowMapper.class), eq("k"))).thenThrow(new DataAccessResourceFailureException("down"));
        assertThat(store.get("k")).isEmpty();

        store.delete("k");
        verify(jdbc).update("DELETE FROM auth_state WHERE state_key = ?", "k");
        when(jdbc.update(eq("DELETE FROM auth_state WHERE state_key = ?"), anyString())).thenThrow(new DataAccessResourceFailureException("down"));
        assertThatThrownBy(() -> store.put("k", state("u1"), Duration.ofMinutes(5)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("Failed to write auth state to DB");
    }

    @Test
    @SuppressWarnings("unchecked")
    void theRedisStoreKeepsStateUnderItsPrefixWithTheTtl() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> values = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(values);
        RedisAuthStateStore store = new RedisAuthStateStore(redis, json);

        store.put("k", state("u1"), Duration.ofMinutes(5));
        verify(values).set(eq("tsk:auth:state:k"), anyString(), eq(Duration.ofMinutes(5)));

        when(values.get("tsk:auth:state:k")).thenReturn(json.writeValueAsString(state("u1")));
        assertThat(store.get("k")).hasValueSatisfying(s -> assertThat(s.getUserId()).isEqualTo("u1"));
        when(values.get("tsk:auth:state:k")).thenReturn(null);
        assertThat(store.get("k")).isEmpty();
        when(values.get("tsk:auth:state:k")).thenReturn("{broken");
        assertThat(store.get("k")).isEmpty();

        store.delete("k");
        verify(redis).delete("tsk:auth:state:k");

        ObjectMapper failing = mock(ObjectMapper.class);
        when(failing.writeValueAsString(any())).thenThrow(new com.fasterxml.jackson.core.JsonProcessingException("no") { });
        assertThatThrownBy(() -> new RedisAuthStateStore(redis, failing).put("k", state("u1"), Duration.ofMinutes(1)))
                .hasMessageContaining("Failed to write auth state to Redis");
    }
}
