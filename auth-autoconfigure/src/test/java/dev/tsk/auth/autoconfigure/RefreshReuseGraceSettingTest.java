package dev.tsk.auth.autoconfigure;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RefreshReuseGraceSettingTest {

    private static AuthProperties withGrace(Duration grace) {
        AuthProperties props = new AuthProperties();
        props.getSession().setRefreshReuseGrace(grace);
        return props;
    }

    @Test
    void defaultsToTenSeconds() {
        assertThat(AuthLoginProtectionConfiguration.refreshReuseGrace(new AuthProperties())).isEqualTo(Duration.ofSeconds(10));
    }

    @Test
    void zeroOrUnsetSwitchesItOff() {
        assertThat(AuthLoginProtectionConfiguration.refreshReuseGrace(withGrace(Duration.ZERO))).isZero();
        assertThat(AuthLoginProtectionConfiguration.refreshReuseGrace(withGrace(null))).isZero();
    }

    @Test
    void aNegativeValueFailsStartup() {
        assertThatThrownBy(() -> AuthLoginProtectionConfiguration.refreshReuseGrace(withGrace(Duration.ofSeconds(-1))))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("refresh-reuse-grace");
    }
}
