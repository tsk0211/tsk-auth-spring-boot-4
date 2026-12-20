package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.adapter.mongo.compat.TskBasicMongoCompatibility;
import dev.tsk.auth.adapter.mongo.compat.TskFullMongoCompatibility;
import dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Chooses which MongoDB features the adapter relies on ({@code tsk.auth.adapter.mongo.compatibility}). */
@Configuration(proxyBeanMethods = false)
class TskMongoCompatibilityConfiguration {

    @Bean
    @ConditionalOnMissingBean(TskMongoCompatibility.class)
    TskMongoCompatibility tskMongoCompatibility(MongoAdapterProperties props) {
        return props.getCompatibility() == MongoAdapterProperties.Compatibility.BASIC
                ? new TskBasicMongoCompatibility()
                : new TskFullMongoCompatibility();
    }
}
