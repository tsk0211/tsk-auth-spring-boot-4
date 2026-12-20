package dev.tsk.payments.service;

import dev.tsk.payments.port.PaymentSettingStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default {@link PaymentsToggle}: payments are on when {@code tsk.payments.enabled} is true and, with
 * {@code runtime-toggle}, the stored switch is on (or, if never set, {@code enabled-at-runtime-default}).
 */
public class TskPaymentsToggle implements PaymentsToggle {

    public static final String KEY = "tsk.payments.enabled";
    private static final Logger log = LoggerFactory.getLogger(TskPaymentsToggle.class);

    private final boolean runtimeToggle;
    private final boolean defaultOn;
    private final PaymentSettingStore settings;

    public TskPaymentsToggle(boolean runtimeToggle, boolean defaultOn, PaymentSettingStore settings) {
        this.runtimeToggle = runtimeToggle && settings != null;
        this.defaultOn = defaultOn;
        this.settings = settings;
    }

    @Override
    public boolean acceptingPayments() {
        if (!runtimeToggle) return true;
        try {
            return settings.get(KEY).filter(v -> !v.isBlank()).map(Boolean::parseBoolean).orElse(defaultOn);
        } catch (RuntimeException e) {
            log.warn("[tsk-payments] Could not read the payments switch; treating payments as off: {}", e.toString());
            return false;
        }
    }

    @Override
    public void set(Boolean on, String actor) {
        if (!runtimeToggle) throw new IllegalStateException("runtime_toggle_off");
        settings.put(KEY, on == null ? "" : on.toString(), actor);
    }

    @Override
    public boolean switchable() {
        return runtimeToggle;
    }
}
