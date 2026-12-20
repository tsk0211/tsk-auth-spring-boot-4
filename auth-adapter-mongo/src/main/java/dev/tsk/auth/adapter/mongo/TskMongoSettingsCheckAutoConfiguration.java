package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.core.storage.TskStorageSettingsCheck;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.data.mongodb.core.MongoTemplate;

/**
 * Registers {@link TskMongoSettingsCheck}. Off when an embedded MongoDB (Flapdoodle) supplies the server, when the
 * application declares its own {@link TskStorageSettingsCheck}, or with
 * {@code tsk.auth.storage.settings-check.enabled=false}.
 */
@AutoConfiguration
@ConditionalOnClass(MongoTemplate.class)
@ConditionalOnMissingClass("de.flapdoodle.embed.mongo.spring.autoconfigure.EmbeddedMongoAutoConfiguration")
@ConditionalOnProperty(name = "tsk.auth.storage.settings-check.enabled", havingValue = "true", matchIfMissing = true)
public class TskMongoSettingsCheckAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(TskStorageSettingsCheck.class)
    static TskMongoSettingsCheck tskMongoSettingsCheck(Environment environment) {
        return new TskMongoSettingsCheck(environment);
    }
}
