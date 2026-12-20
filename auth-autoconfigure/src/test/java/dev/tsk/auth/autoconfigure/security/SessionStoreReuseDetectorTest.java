package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.SessionStore;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SessionStoreReuseDetectorTest {

    @Test
    void itDelegatesToTheStoresCompareAndSet() {
        SessionStore store = mock(SessionStore.class);
        when(store.supportsRefreshVersions()).thenReturn(true);
        when(store.advanceRefreshVersion("s1", 0)).thenReturn(true);
        when(store.advanceRefreshVersion("s1", 1)).thenReturn(false);
        var detector = new SessionStoreRefreshTokenReuseDetector(store);

        assertThat(detector.tryAdvance("s1", 0)).isTrue();
        assertThat(detector.tryAdvance("s1", 1)).isFalse();
        detector.forget("s1");
        verify(store).advanceRefreshVersion("s1", 0);
    }

    @Test
    void aStoreThatCannotKeepVersionsFailsAtStartupNotAtTheFirstRefresh() {
        SessionStore custom = mock(SessionStore.class);   // supportsRefreshVersions() is false
        assertThatThrownBy(() -> new SessionStoreRefreshTokenReuseDetector(custom))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("reuse-detection=db");
    }
}
