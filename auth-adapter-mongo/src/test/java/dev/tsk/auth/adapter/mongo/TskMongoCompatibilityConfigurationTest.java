package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.adapter.mongo.compat.TskBasicMongoCompatibility;
import dev.tsk.auth.adapter.mongo.compat.TskFullMongoCompatibility;
import dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;

class TskMongoCompatibilityConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(MongoAdapterProperties.class)
    static class Props { }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(Props.class, TskMongoCompatibilityConfiguration.class);

    @Test
    void fullByDefault() {
        runner.run(ctx -> assertThat(ctx.getBean(TskMongoCompatibility.class)).isInstanceOf(TskFullMongoCompatibility.class));
    }

    @Test
    void basicWhenAsked() {
        runner.withPropertyValues("tsk.auth.adapter.mongo.compatibility=basic")
                .run(ctx -> assertThat(ctx.getBean(TskMongoCompatibility.class)).isInstanceOf(TskBasicMongoCompatibility.class));
    }

    @Test
    void backsOffForTheApplicationsOwnBean() {
        TskMongoCompatibility own = new TskBasicMongoCompatibility();
        runner.withBean(TskMongoCompatibility.class, () -> own)
                .run(ctx -> assertThat(ctx.getBean(TskMongoCompatibility.class)).isSameAs(own));
    }
}
