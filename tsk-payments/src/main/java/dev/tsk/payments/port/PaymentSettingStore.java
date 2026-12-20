package dev.tsk.payments.port;

import java.util.Optional;

/** Where the runtime on/off switch is kept, so it holds across instances and restarts: memory, jpa, mongo or your own bean. */
public interface PaymentSettingStore {

    Optional<String> get(String key);

    void put(String key, String value, String actor);
}
