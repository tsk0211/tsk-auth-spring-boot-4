package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.core.storage.TskStorageSettingsCheck;
import dev.tsk.auth.core.storage.TskStorageSetupException;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.mock.env.MockEnvironment;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskMongoSettingsCheckTest {

    private static final String FLAPDOODLE = "de.flapdoodle.embed.mongo.spring.autoconfigure";

    // Blank values hide a connection set as a system property by another test in the same JVM (see AbstractMongoStoreTest).
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TskMongoSettingsCheckAutoConfiguration.class))
            .withClassLoader(new FilteredClassLoader(FLAPDOODLE))
            .withPropertyValues(TskMongoSettingsCheck.DEFAULT_CONNECTION_PROPERTIES.stream().map(p -> p + "=").toArray(String[]::new));

    @Test
    void failsWithoutAnyConnectionSetting() {
        TskMongoSettingsCheck check = new TskMongoSettingsCheck(new MockEnvironment());
        assertThatThrownBy(check::check)
                .isInstanceOf(TskStorageSetupException.class)
                .hasMessageContaining("no MongoDB-compatible database connection")
                .satisfies(e -> assertThat(((TskStorageSetupException) e).getAction()).contains("spring.data.mongodb.uri"));
    }

    @Test
    void passesWithAnyKnownConnectionSetting() {
        for (String name : TskMongoSettingsCheck.DEFAULT_CONNECTION_PROPERTIES) {
            MockEnvironment env = new MockEnvironment().withProperty(name, "value");
            assertThatCode(new TskMongoSettingsCheck(env)::check).as(name).doesNotThrowAnyException();
        }
    }

    @Test
    void blankSettingDoesNotCount() {
        MockEnvironment env = new MockEnvironment().withProperty("spring.data.mongodb.uri", " ");
        assertThatThrownBy(new TskMongoSettingsCheck(env)::check).isInstanceOf(TskStorageSetupException.class);
    }

    @Test
    void connectionPropertiesCanBeReplaced() {
        MockEnvironment env = new MockEnvironment().withProperty("my.mongo", "mongodb://db/app");
        assertThatCode(new TskMongoSettingsCheck(env, List.of("my.mongo"))::check).doesNotThrowAnyException();
    }

    @Test
    void stopsStartupBeforeBeansWhenNotConfigured() {
        runner.run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(NestedExceptionUtils.getMostSpecificCause(ctx.getStartupFailure()))
                    .isInstanceOf(TskStorageSetupException.class);
        });
    }

    @Test
    void startsWhenConfigured() {
        runner.withPropertyValues("spring.data.mongodb.uri=mongodb://localhost/app")
                .run(ctx -> assertThat(ctx).hasNotFailed().hasSingleBean(TskMongoSettingsCheck.class));
    }

    @Test
    void canBeSwitchedOff() {
        runner.withPropertyValues("tsk.auth.storage.settings-check.enabled=false")
                .run(ctx -> assertThat(ctx).hasNotFailed().doesNotHaveBean(TskStorageSettingsCheck.class));
    }

    @Test
    void backsOffForTheApplicationsOwnCheck() {
        runner.withBean("myCheck", TskStorageSettingsCheck.class, () -> () -> { })
                .run(ctx -> assertThat(ctx).hasNotFailed().doesNotHaveBean(TskMongoSettingsCheck.class));
    }

    @Test
    void offWhenEmbeddedMongoSuppliesTheServer() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(TskMongoSettingsCheckAutoConfiguration.class))
                .run(ctx -> assertThat(ctx).hasNotFailed().doesNotHaveBean(TskMongoSettingsCheck.class));
    }
}
