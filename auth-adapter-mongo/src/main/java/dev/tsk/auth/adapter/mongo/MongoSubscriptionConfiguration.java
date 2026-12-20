package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.adapter.mongo.store.MongoPlanStore;
import dev.tsk.auth.adapter.mongo.store.MongoRuntimeSettingStore;
import dev.tsk.auth.adapter.mongo.store.MongoSubscriptionStore;
import dev.tsk.auth.adapter.mongo.store.MongoUsageStore;
import dev.tsk.auth.core.port.PlanStore;
import dev.tsk.auth.core.port.RuntimeSettingStore;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.UsageStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.core.MongoTemplate;

/** Plans, subscriptions, usage and runtime settings in MongoDB, for auth-subscription ({@code tsk.auth.subscription.enabled=true}). */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tsk.auth.subscription", name = "enabled", havingValue = "true")
class MongoSubscriptionConfiguration {

    @Bean
    @ConditionalOnMissingBean(PlanStore.class)
    MongoPlanStore mongoPlanStore(MongoTemplate mongoTemplate, MongoAdapterProperties props) {
        MongoPlanStore store = new MongoPlanStore(mongoTemplate);
        if (props.isCreateIndexes()) store.createIndexes();
        return store;
    }

    @Bean
    @ConditionalOnMissingBean(SubscriptionStore.class)
    MongoSubscriptionStore mongoSubscriptionStore(MongoTemplate mongoTemplate, MongoAdapterProperties props) {
        MongoSubscriptionStore store = new MongoSubscriptionStore(mongoTemplate);
        if (props.isCreateIndexes()) store.createIndexes();
        return store;
    }

    @Bean
    @ConditionalOnMissingBean(UsageStore.class)
    MongoUsageStore mongoUsageStore(MongoTemplate mongoTemplate) {
        return new MongoUsageStore(mongoTemplate);
    }

    @Bean
    @ConditionalOnMissingBean(RuntimeSettingStore.class)
    MongoRuntimeSettingStore mongoRuntimeSettingStore(MongoTemplate mongoTemplate) {
        return new MongoRuntimeSettingStore(mongoTemplate);
    }
}
