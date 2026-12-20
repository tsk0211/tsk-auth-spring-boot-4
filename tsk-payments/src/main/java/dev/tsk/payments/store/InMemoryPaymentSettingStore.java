package dev.tsk.payments.store;

import dev.tsk.payments.port.PaymentSettingStore;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Settings in memory: the runtime switch lasts until restart. */
public class InMemoryPaymentSettingStore implements PaymentSettingStore {

    private final Map<String, String> values = new ConcurrentHashMap<>();

    @Override
    public Optional<String> get(String key) {
        return Optional.ofNullable(values.get(key));
    }

    @Override
    public void put(String key, String value, String actor) {
        if (value == null || value.isEmpty()) values.remove(key);
        else values.put(key, value);
    }
}
