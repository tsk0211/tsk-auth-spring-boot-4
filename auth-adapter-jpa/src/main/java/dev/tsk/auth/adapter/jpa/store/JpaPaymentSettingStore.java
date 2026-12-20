package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentSetting;
import dev.tsk.auth.adapter.jpa.repository.JpaPaymentSettingRepository;
import dev.tsk.payments.port.PaymentSettingStore;

import java.time.Clock;
import java.util.Optional;

/** Runtime settings of tsk-payments (the on/off switch) in this database, shared by every instance. */
public class JpaPaymentSettingStore implements PaymentSettingStore {

    private final JpaPaymentSettingRepository repo;
    private final Clock clock;

    public JpaPaymentSettingStore(JpaPaymentSettingRepository repo, Clock clock) {
        this.repo = repo;
        this.clock = clock;
    }

    @Override
    public Optional<String> get(String key) {
        return repo.findById(key).map(JpaPaymentSetting::getValue);
    }

    @Override
    public void put(String key, String value, String actor) {
        JpaPaymentSetting row = repo.findById(key).orElseGet(JpaPaymentSetting::new);
        row.setKey(key);
        row.setValue(value);
        row.setUpdatedBy(actor);
        row.setUpdatedAt(clock.instant());
        repo.save(row);
    }
}
