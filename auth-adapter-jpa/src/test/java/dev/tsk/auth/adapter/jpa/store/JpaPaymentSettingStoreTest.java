package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentSetting;
import dev.tsk.auth.adapter.jpa.repository.JpaPaymentSettingRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.test.context.ContextConfiguration;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

/** A payment setting is stored once per key, with who changed it last and when. */
@DataJpaTest(properties = "spring.flyway.enabled=false")
@ContextConfiguration(classes = JpaStoreTestConfig.class)
class JpaPaymentSettingStoreTest {

    private static final Instant NOW = Instant.parse("2026-12-19T10:00:00Z");

    @Autowired JpaPaymentSettingRepository repo;

    @Test
    void aSettingIsCreatedThenChangedInPlace() {
        JpaPaymentSettingStore store = new JpaPaymentSettingStore(repo, Clock.fixed(NOW, ZoneOffset.UTC));
        assertThat(store.get("tsk.payments.enabled")).isEmpty();

        store.put("tsk.payments.enabled", "false", "admin-1");
        store.put("tsk.payments.enabled", "true", "admin-2");

        assertThat(store.get("tsk.payments.enabled")).contains("true");
        assertThat(repo.count()).isEqualTo(1);
        JpaPaymentSetting row = repo.findById("tsk.payments.enabled").orElseThrow();
        assertThat(row.getUpdatedBy()).isEqualTo("admin-2");
        assertThat(row.getUpdatedAt()).isEqualTo(NOW);
        assertThat(row.getKey()).isEqualTo("tsk.payments.enabled");
    }
}
