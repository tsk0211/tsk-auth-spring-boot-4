package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.core.storage.TskStorageSettingsCheck;
import dev.tsk.auth.core.storage.TskStorageSetupException;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Objects;

/**
 * Stops startup when no MongoDB connection is configured. Without one, Spring Boot quietly connects to
 * {@code localhost:27017} and the first query waits about 30 seconds before it fails, far from the cause.
 *
 * Runs as a bean factory post-processor, so it is checked before any Mongo client or store bean is created. Any of
 * {@link #DEFAULT_CONNECTION_PROPERTIES} counts as configured; the list can be replaced through the constructor.
 */
public class TskMongoSettingsCheck implements TskStorageSettingsCheck, BeanFactoryPostProcessor {

    /** Spring Boot's connection settings on both lines: {@code spring.mongodb.*} (Boot 4) and {@code spring.data.mongodb.*}. */
    public static final List<String> DEFAULT_CONNECTION_PROPERTIES = List.of(
            "spring.mongodb.uri", "spring.mongodb.host",
            "spring.data.mongodb.uri", "spring.data.mongodb.host");

    private final Environment environment;
    private final List<String> connectionProperties;

    public TskMongoSettingsCheck(Environment environment) {
        this(environment, DEFAULT_CONNECTION_PROPERTIES);
    }

    public TskMongoSettingsCheck(Environment environment, List<String> connectionProperties) {
        this.environment = Objects.requireNonNull(environment, "environment");
        this.connectionProperties = List.copyOf(connectionProperties);
    }

    @Override
    public void check() {
        boolean configured = connectionProperties.stream()
                .anyMatch(name -> StringUtils.hasText(environment.getProperty(name)));
        if (!configured) {
            throw new TskStorageSetupException(
                    "tsk-auth stores its data through auth-adapter-mongo, but no MongoDB-compatible database connection is set.",
                    "Set spring.data.mongodb.uri (Spring Boot 4: spring.mongodb.uri), for example "
                            + "mongodb://localhost:27017/myapp. To run without this check, set "
                            + "tsk.auth.storage.settings-check.enabled=false.");
        }
    }

    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
        check();
    }
}
