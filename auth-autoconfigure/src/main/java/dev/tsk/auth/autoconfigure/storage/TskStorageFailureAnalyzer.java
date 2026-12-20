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
 *   <li>the JPA adapter with no data source URL or JDBC driver (Spring Boot's own report suggests an embedded
 *       database, which tsk-auth does not support);</li>
 *   <li>the JPA adapter running on H2, whose SQL the PostgreSQL schema does not fit.</li>
 * </ul>
 * Ordered first so it is used ahead of Spring Boot's general analyzers. Any other failure is left to them.
 */
public class TskStorageFailureAnalyzer implements FailureAnalyzer, Ordered {

    static final String PORT_PACKAGE = "dev.tsk.auth.core.port.";
    static final String JPA_ADAPTER = "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration";
    static final String MONGO_ADAPTER = "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration";
    static final String DATA_SOURCE_FAILURE = "DataSourceBeanCreationException";
    static final String H2_PACKAGE = "org.h2.";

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
                    "Add one storage adapter and its database settings: store.kulkarni.tsk:auth-adapter-jpa with the "
                            + "PostgreSQL driver and spring.datasource.url, or store.kulkarni.tsk:auth-adapter-mongo with "
                            + "spring.data.mongodb.uri.",
                    root);
        }
        if (DATA_SOURCE_FAILURE.equals(t.getClass().getSimpleName()) && classPresent.test(JPA_ADAPTER)) {
            return new FailureAnalysis(
                    "tsk-auth uses PostgreSQL (auth-adapter-jpa is on the classpath), but the data source is not "
                            + "configured: " + t.getMessage(),
                    "Set spring.datasource.url (for example jdbc:postgresql://localhost:5432/myapp), "
                            + "spring.datasource.username and spring.datasource.password, and add the PostgreSQL driver "
                            + "(org.postgresql:postgresql, runtime scope). An embedded database such as H2 does not work.",
                    root);
        }
        if (t.getClass().getName().startsWith(H2_PACKAGE) && classPresent.test(JPA_ADAPTER)) {
            return new FailureAnalysis(
                    "tsk-auth's JPA adapter needs PostgreSQL, but the application is using H2: " + t.getMessage(),
                    "Point spring.datasource.url at a PostgreSQL database (for example "
                            + "jdbc:postgresql://localhost:5432/myapp) and add org.postgresql:postgresql. "
                            + "If H2 came in only for tests, give it test scope.",
                    root);
        }
        return null;
    }

    private static boolean isPort(NoSuchBeanDefinitionException missing) {
        return describe(missing).startsWith(PORT_PACKAGE);
    }

    private static String describe(NoSuchBeanDefinitionException missing) {
        ResolvableType type = missing.getResolvableType();
        Class<?> raw = type == null ? null : type.resolve();
        return raw != null ? raw.getName() : String.valueOf(missing.getBeanName());
    }

    private boolean noAdapter() {
        return !classPresent.test(JPA_ADAPTER) && !classPresent.test(MONGO_ADAPTER);
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }
}
