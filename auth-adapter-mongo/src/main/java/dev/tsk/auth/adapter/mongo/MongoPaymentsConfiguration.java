package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.adapter.mongo.store.MongoPaymentSettingStore;
import dev.tsk.auth.adapter.mongo.store.MongoPaymentStore;
import dev.tsk.auth.adapter.mongo.store.MongoPaymentWebhookEventStore;
import dev.tsk.payments.port.PaymentSettingStore;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.port.WebhookEventStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.core.MongoTemplate;

import java.time.Clock;

/**
 * Payment stores in MongoDB, when tsk-payments is present, {@code tsk.payments.enabled=true} and
 * {@code tsk.payments.store} is unset, {@code auto} or {@code mongo}. Guarded by class name, so nothing here loads
 * tsk-payments classes when that optional library is absent.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(name = "dev.tsk.payments.port.PaymentStore")
@ConditionalOnExpression("${tsk.payments.enabled:false} and "
        + "{'auto', 'mongo', ''}.contains('${tsk.payments.store:auto}'.trim().toLowerCase())")
class MongoPaymentsConfiguration {

    @Bean
    @ConditionalOnMissingBean(PaymentStore.class)
    PaymentStore mongoPaymentStore(MongoTemplate mongoTemplate, MongoAdapterProperties props) {
        MongoPaymentStore store = new MongoPaymentStore(mongoTemplate);
        if (props.isCreateIndexes()) store.createIndexes();
        return store;
    }

    @Bean
    @ConditionalOnMissingBean(WebhookEventStore.class)
    WebhookEventStore mongoPaymentWebhookEventStore(MongoTemplate mongoTemplate) {
        return new MongoPaymentWebhookEventStore(mongoTemplate);
    }

    @Bean
    @ConditionalOnMissingBean(PaymentSettingStore.class)
    PaymentSettingStore mongoPaymentSettingStore(MongoTemplate mongoTemplate) {
        return new MongoPaymentSettingStore(mongoTemplate, Clock.systemUTC());
    }
}
