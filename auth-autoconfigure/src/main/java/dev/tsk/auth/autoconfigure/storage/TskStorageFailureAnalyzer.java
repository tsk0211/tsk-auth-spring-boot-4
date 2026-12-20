package dev.tsk.auth.autoconfigure.storage;

import dev.tsk.auth.core.storage.TskStorageSetupException;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.core.Ordered;
import org.springframework.core.ResolvableType;
import org.springframework.util.ClassUtils;

import java.util.function.Predicate;

/**
 * Turns the storage setup failures a new application hits into a startup report that says what to add or set:
 * <ul>
 *   <li>a {@link TskStorageSetupException} from an adapter's {@code TskStorageSettingsCheck};</li>
 *   <li>no storage adapter on the classpath (a missing bean from {@code dev.tsk.auth.core.port});</li>
 *   <li>the JPA adapter with no data source URL or JDBC driver;</li>
 *   <li>a database that Flyway has no support module for, so the auth tables cannot be created;</li>
 *   <li>a MongoDB-compatible database without collations, partial or TTL indexes, used in the adapter's full mode.</li>
 * </ul>
 * Ordered first so it is used ahead of Spring Boot's general analyzers. Any other failure is left to them.
 */
public class TskStorageFailureAnalyzer implements FailureAnalyzer, Ordered {

    static final String PORT_PACKAGE = "dev.tsk.auth.core.port.";
    static final String JPA_ADAPTER = "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration";
    static final String MONGO_ADAPTER = "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration";
    static final String DATA_SOURCE_FAILURE = "DataSourceBeanCreationException";
    static final String FLYWAY_FAILURE = "FlywayException";
    static final String MONGO_COMMAND_FAILURE = "MongoCommandException";

    private final Predicate<String> classPresent;

    public TskStorageFailureAnalyzer() {
        this(name -> ClassUtils.isPresent(name, TskStorageFailureAnalyzer.class.getClassLoader()));
    }

    TskStorageFailureAnalyzer(Predicate<String> classPresent) {
        this.classPresent = classPresent;
    }

    @Override
    public FailureAnalysis analyze(Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause() == t ? null : t.getCause()) {
            FailureAnalysis analysis = analyzeOne(t, failure);
            if (analysis != null) {
                return analysis;
            }
        }
        return null;
    }

    private FailureAnalysis analyzeOne(Throwable t, Throwable root) {
        if (t instanceof TskStorageSetupException setup) {
            return new FailureAnalysis(setup.getMessage(), setup.getAction(), root);
        }
        if (t instanceof NoSuchBeanDefinitionException missing && isPort(missing) && noAdapter()) {
            return new FailureAnalysis(
                    "tsk-auth has no storage adapter, so it has nowhere to keep users, sessions and keys "
                            + "(missing bean: " + describe(missing) + ").",
                    "Add one storage adapter and its database settings: store.kulkarni.tsk:auth-adapter-jpa for a SQL "
                            + "database (with its JDBC driver and spring.datasource.url), or store.kulkarni.tsk:auth-adapter-mongo "
                            + "for a MongoDB-compatible database (with spring.data.mongodb.uri). You can also provide your own "
                            + "stores by implementing the tsk-auth store interfaces.",
                    root);
        }
        if (DATA_SOURCE_FAILURE.equals(t.getClass().getSimpleName()) && classPresent.test(JPA_ADAPTER)) {
            return new FailureAnalysis(
                    "tsk-auth stores its data through auth-adapter-jpa, but the data source is not configured: "
                            + t.getMessage(),
                    "Set spring.datasource.url, spring.datasource.username and spring.datasource.password for your SQL "
                            + "database, and add its JDBC driver (for example org.postgresql:postgresql or "
                            + "com.mysql:mysql-connector-j, runtime scope).",
                    root);
        }
        if (FLYWAY_FAILURE.equals(t.getClass().getSimpleName()) && isUnsupportedDatabase(t.getMessage())
                && classPresent.test(JPA_ADAPTER)) {
            return new FailureAnalysis(
                    "tsk-auth creates its tables with Flyway, which has no support for this database yet: " + t.getMessage(),
                    "Add the Flyway module for your database (org.flywaydb:flyway-database-<name>; PostgreSQL and MySQL "
                            + "support come with auth-adapter-jpa). If the column types need changing, set "
                            + "tsk.auth.jpa.schema.placeholders.* or declare your own TskSqlSchemaPlaceholders bean.",
                    root);
        }
        if (MONGO_COMMAND_FAILURE.equals(t.getClass().getSimpleName()) && isUnsupportedMongoIndex(t.getMessage())
                && classPresent.test(MONGO_ADAPTER)) {
            return new FailureAnalysis(
                    "tsk-auth's Mongo adapter needs a feature this MongoDB-compatible database does not have: " + t.getMessage(),
                    "Set tsk.auth.adapter.mongo.compatibility=basic. The adapter then matches emails and usernames without "
                            + "collations, uses sparse instead of partial indexes and removes expired state itself.",
                    root);
        }
        return null;
    }

    private static boolean isUnsupportedMongoIndex(String message) {
        if (message == null) return false;
        boolean unsupported = message.contains("not implemented") || message.contains("not supported")
                || message.contains("NotImplemented");
        return unsupported && (message.contains("collation") || message.contains("partialFilterExpression")
                || message.contains("expireAfterSeconds"));
    }

    private static boolean isPort(NoSuchBeanDefinitionException missing) {
        return describe(missing).startsWith(PORT_PACKAGE);
    }

    private static String describe(NoSuchBeanDefinitionException missing) {
        ResolvableType type = missing.getResolvableType();
        Class<?> raw = type == null ? null : type.resolve();
        return raw != null ? raw.getName() : String.valueOf(missing.getBeanName());
    }

    private static boolean isUnsupportedDatabase(String message) {
        return message != null && (message.contains("Unsupported Database") || message.contains("No database found"));
    }

    private boolean noAdapter() {
        return !classPresent.test(JPA_ADAPTER) && !classPresent.test(MONGO_ADAPTER);
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }
}
