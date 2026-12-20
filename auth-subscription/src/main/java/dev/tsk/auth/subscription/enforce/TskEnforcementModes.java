package dev.tsk.auth.subscription.enforce;

import dev.tsk.auth.core.port.RuntimeSettingStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Locale;

/** Default {@link EnforcementModeSource}: the YAML mode, unless an admin stored an override and overrides are allowed. */
public class TskEnforcementModes implements EnforcementModeSource {

    public static final String KEY = "tsk.auth.subscription.enforcement.mode";
    private static final Logger log = LoggerFactory.getLogger(TskEnforcementModes.class);

    private final EnforcementMode configured;
    private final boolean overridable;
    private final RuntimeSettingStore settings;

    public TskEnforcementModes(EnforcementMode configured, boolean overridable, RuntimeSettingStore settings) {
        this.configured = configured == null ? EnforcementMode.OFF : configured;
        this.overridable = overridable && settings != null;
        this.settings = settings;
    }

    @Override
    public EnforcementMode current() {
        if (!overridable) return configured;
        try {
            return settings.get(KEY).filter(v -> !v.isBlank())
                    .map(v -> EnforcementMode.valueOf(v.trim().toUpperCase(Locale.ROOT))).orElse(configured);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Could not read the enforcement override, using {}: {}", configured, e.toString());
            return configured;
        }
    }

    @Override
    public void override(EnforcementMode mode, String actor) {
        if (!overridable) throw new IllegalStateException("runtime override is off");
        settings.put(KEY, mode == null ? "" : mode.name(), actor);
    }

    @Override
    public boolean overridable() {
        return overridable;
    }
}
