package dev.tsk.auth.autoconfigure.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthState;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthStateStoreCleanupTest {

    private static AuthState state() {
        return new AuthState();
    }

    @Test
    void inMemory_refusesNewStatesWhenFull_butStillUpdatesExistingOnes() {
        InMemoryAuthStateStore store = new InMemoryAuthStateStore(2);
        store.put("a", state(), Duration.ofMinutes(5));
        store.put("b", state(), Duration.ofMinutes(5));

        assertThatThrownBy(() -> store.put("c", state(), Duration.ofMinutes(5))).isInstanceOf(IllegalStateException.class);
        store.put("a", state(), Duration.ofMinutes(5));
        assertThat(store.size()).isEqualTo(2);
    }

    @Test
    void inMemory_expiredStatesMakeRoomWhenFull() {
        InMemoryAuthStateStore store = new InMemoryAuthStateStore(2);
        store.put("a", state(), Duration.ofMillis(-1));
        store.put("b", state(), Duration.ofMillis(-1));

        store.put("c", state(), Duration.ofMinutes(5));

        assertThat(store.size()).isEqualTo(1);
        assertThat(store.get("c")).isPresent();
    }

    @Test
    void inMemory_sweepsExpiredStatesAsItGoes() {
        InMemoryAuthStateStore store = new InMemoryAuthStateStore();
        for (int i = 0; i < InMemoryAuthStateStore.SWEEP_EVERY - 1; i++) {
            store.put("old-" + i, state(), Duration.ofMillis(-1));
        }
        store.put("live", state(), Duration.ofMinutes(5));   // this write triggers the sweep

        assertThat(store.size()).isEqualTo(1);
    }

    @Test
    void jdbc_deletesExpiredRowsEveryFewHundredWrites() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ObjectMapper mapper = mock(ObjectMapper.class);
        when(mapper.writeValueAsString(any())).thenReturn("{}");
        JdbcAuthStateStore store = new JdbcAuthStateStore(jdbc, mapper);

        for (int i = 0; i < JdbcAuthStateStore.PURGE_EVERY - 1; i++) store.put("k" + i, state(), Duration.ofMinutes(5));
        verify(jdbc, never()).update(eq("DELETE FROM auth_state WHERE expires_at < ?"), any(Object[].class));

        store.put("last", state(), Duration.ofMinutes(5));
        verify(jdbc, times(1)).update(eq("DELETE FROM auth_state WHERE expires_at < ?"), any(Object[].class));
    }

    @Test
    void jdbc_aFailingCleanupNeverFailsTheLogin() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ObjectMapper mapper = mock(ObjectMapper.class);
        when(mapper.writeValueAsString(any())).thenReturn("{}");
        when(jdbc.update(eq("DELETE FROM auth_state WHERE expires_at < ?"), any(Object[].class)))
                .thenThrow(new org.springframework.dao.DataAccessResourceFailureException("down"));
        JdbcAuthStateStore store = new JdbcAuthStateStore(jdbc, mapper);

        for (int i = 0; i < JdbcAuthStateStore.PURGE_EVERY; i++) store.put("k" + i, state(), Duration.ofMinutes(5));
        verify(jdbc, times(JdbcAuthStateStore.PURGE_EVERY)).update(eq("INSERT INTO auth_state (state_key, state_value, expires_at) VALUES (?, ?, ?)"), anyString(), anyString(), any());
    }
}
