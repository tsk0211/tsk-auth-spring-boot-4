package dev.tsk.auth.adapter.mongo;

import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.core.MongoTemplate;

/** The email outbox in MongoDB, when tsk-email is present and {@code tsk.email.outbox.store} is unset, auto or mongo. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(name = "dev.tsk.email.outbox.EmailOutboxStore")
@org.springframework.context.annotation.Conditional(OnMongoOutboxStore.class)
class MongoEmailOutboxConfiguration {

    @Bean
    @ConditionalOnMissingBean(dev.tsk.email.outbox.EmailOutboxStore.class)
    dev.tsk.email.outbox.EmailOutboxStore mongoEmailOutboxStore(MongoTemplate mongoTemplate, MongoAdapterProperties props) {
        var store = new dev.tsk.auth.adapter.mongo.store.MongoEmailOutboxStore(mongoTemplate);
        if (props.isCreateIndexes()) store.createIndexes();
        return store;
    }
}
