package dev.tsk.auth.subscription.enforce;

import dev.tsk.auth.core.port.RuntimeSettingStore;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskEnforcementModesTest {

    private final Map<String, String> values = new HashMap<>();
    private final RuntimeSettingStore settings = new RuntimeSettingStore() {
        @Override public Optional<String> get(String key) { return Optional.ofNullable(values.get(key)); }
        @Override public void put(String key, String value, String actor) { values.put(key, value); }
    };

    @Test
    void anAdminOverrideWinsUntilItIsCleared() {
        TskEnforcementModes modes = new TskEnforcementModes(EnforcementMode.WARN, true, settings);
        assertThat(modes.overridable()).isTrue();
        assertThat(modes.current()).isEqualTo(EnforcementMode.WARN);

        modes.override(EnforcementMode.ENFORCE, "owner");
        assertThat(modes.current()).isEqualTo(EnforcementMode.ENFORCE);

        values.put(TskEnforcementModes.KEY, " off ");
        assertThat(modes.current()).isEqualTo(EnforcementMode.OFF);

        modes.override(null, "owner");
        assertThat(modes.current()).as("blank goes back to the YAML value").isEqualTo(EnforcementMode.WARN);
    }

    @Test
    void withOverridesOffOrNoStoreTheYamlValueAlwaysApplies() {
        values.put(TskEnforcementModes.KEY, "ENFORCE");

        TskEnforcementModes off = new TskEnforcementModes(EnforcementMode.WARN, false, settings);
        assertThat(off.current()).isEqualTo(EnforcementMode.WARN);
        assertThat(off.overridable()).isFalse();
        assertThatThrownBy(() -> off.override(EnforcementMode.OFF, "owner")).hasMessageContaining("runtime override is off");

        assertThat(new TskEnforcementModes(null, true, null).current()).isEqualTo(EnforcementMode.OFF);
    }

    @Test
    void anUnreadableOverrideFallsBackToTheYamlValue() {
        values.put(TskEnforcementModes.KEY, "LOUD");
        assertThat(new TskEnforcementModes(EnforcementMode.ENFORCE, true, settings).current()).isEqualTo(EnforcementMode.ENFORCE);

        RuntimeSettingStore broken = new RuntimeSettingStore() {
            @Override public Optional<String> get(String key) { throw new IllegalStateException("db down"); }
            @Override public void put(String key, String value, String actor) { }
        };
        assertThat(new TskEnforcementModes(EnforcementMode.WARN, true, broken).current()).isEqualTo(EnforcementMode.WARN);
    }
}
