package dev.tsk.auth.core.authz.rbac;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PermissionTest {

    @Test
    void parsesResourceAndAction() {
        Permission p = Permission.parse("document:read");
        assertThat(p.resource()).isEqualTo("document");
        assertThat(p.action()).isEqualTo("read");
        assertThat(p).hasToString("document:read");
        assertThat(Permission.parse("a:b:c").action()).isEqualTo("b:c");
    }

    @Test
    void refusesMalformedPermissions() {
        assertThatThrownBy(() -> Permission.parse(null)).hasMessageContaining("must not be null");
        assertThatThrownBy(() -> Permission.parse("document")).hasMessageContaining("resource:action");
        assertThatThrownBy(() -> Permission.parse(":read")).hasMessageContaining("resource:action");
        assertThatThrownBy(() -> Permission.parse("document:")).hasMessageContaining("resource:action");
        assertThatThrownBy(() -> new Permission(null, "read")).hasMessageContaining("resource");
        assertThatThrownBy(() -> new Permission(" ", "read")).hasMessageContaining("resource");
        assertThatThrownBy(() -> new Permission("doc", null)).hasMessageContaining("action");
        assertThatThrownBy(() -> new Permission("doc", "")).hasMessageContaining("action");
    }

    @Test
    void aWildcardActionCoversEveryActionOnItsResourceOnly() {
        Permission all = Permission.parse("document:*");
        assertThat(all.matches(Permission.parse("document:delete"))).isTrue();
        assertThat(all.matches(Permission.parse("invoice:delete"))).isFalse();
        Permission read = Permission.parse("document:read");
        assertThat(read.matches(Permission.parse("document:read"))).isTrue();
        assertThat(read.matches(Permission.parse("document:write"))).isFalse();
    }
}
