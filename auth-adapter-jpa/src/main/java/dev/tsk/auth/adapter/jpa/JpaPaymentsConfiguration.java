package dev.tsk.auth.adapter.jpa;

import dev.tsk.auth.adapter.jpa.repository.JpaPaymentRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaPaymentSettingRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaPaymentWebhookEventRepository;
import dev.tsk.auth.adapter.jpa.store.JpaPaymentSettingStore;
import dev.tsk.auth.adapter.jpa.store.JpaPaymentStore;
import dev.tsk.auth.adapter.jpa.store.JpaPaymentWebhookEventStore;
import dev.tsk.payments.port.PaymentSettingStore;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.port.WebhookEventStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * Payment stores in this database, when tsk-payments is present, {@code tsk.payments.enabled=true} and
 * {@code tsk.payments.store=jpa}. Guarded by class name, so nothing here loads tsk-payments classes when that
 * optional library is absent. Tables come from migration V23.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(name = "dev.tsk.payments.port.PaymentStore")
@ConditionalOnExpression("${tsk.payments.enabled:false} and '${tsk.payments.store:auto}'.trim().equalsIgnoreCase('jpa')")
class JpaPaymentsConfiguration {

    @Bean
    @ConditionalOnMissingBean(PaymentStore.class)
    PaymentStore jpaPaymentStore(JpaPaymentRepository repo) {
        return new JpaPaymentStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(WebhookEventStore.class)
    WebhookEventStore jpaPaymentWebhookEventStore(JpaPaymentWebhookEventRepository repo) {
        return new JpaPaymentWebhookEventStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(PaymentSettingStore.class)
    PaymentSettingStore jpaPaymentSettingStore(JpaPaymentSettingRepository repo) {
        return new JpaPaymentSettingStore(repo, Clock.systemUTC());
    }
}
