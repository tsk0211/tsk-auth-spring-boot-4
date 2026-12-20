package dev.tsk.auth.core.authz.rbac;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RoleNamesTest {

    @Test
    void ordinaryNamesAreAccepted() {
        for (String ok : new String[] {"OWNER", "ADMIN", "AGENT_OWNER", "billing-manager", "team.lead", "R2D2", "a"}) {
            assertThat(RoleNames.isValid(ok)).as(ok).isTrue();
        }
        assertThat(RoleNames.isValid("A".repeat(100))).isTrue();
    }

    @Test
    void namesThatWouldBreakTheCachesHeadersOrLogsAreRefused() {
        for (String bad : new String[] {"", " ", "TOOL:run", "A,B", "with space", "tab\t", "new\nline", "a/b", "caf\u00e9", "A".repeat(101)}) {
            assertThat(RoleNames.isValid(bad)).as(bad).isFalse();
        }
        assertThat(RoleNames.isValid(null)).isFalse();
    }

    @Test
    void requireValidThrowsWithTheOffendingName() {
        assertThatThrownBy(() -> RoleNames.requireValid("A:B")).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("A:B");
        assertThat(RoleNames.requireValid("ADMIN")).isEqualTo("ADMIN");
    }
}
