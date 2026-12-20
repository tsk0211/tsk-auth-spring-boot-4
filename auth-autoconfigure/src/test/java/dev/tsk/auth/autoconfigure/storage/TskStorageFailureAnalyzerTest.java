package dev.tsk.auth.autoconfigure.storage;

import dev.tsk.auth.core.port.SigningKeyStore;
import dev.tsk.auth.core.storage.TskStorageSetupException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.core.Ordered;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class TskStorageFailureAnalyzerTest {

    private static TskStorageFailureAnalyzer with(String... present) {
        Set<String> classes = Set.of(present);
        return new TskStorageFailureAnalyzer(classes::contains);
    }

    /** Stands in for Spring Boot's DataSourceProperties.DataSourceBeanCreationException, matched by simple name. */
    static class DataSourceBeanCreationException extends RuntimeException {
        DataSourceBeanCreationException(String message) {
            super(message);
        }
    }

    @Test
    void reportsASetupExceptionAsItIs() {
        Exception failure = new RuntimeException("wrap", new TskStorageSetupException("no url", "set it"));
        FailureAnalysis a = with().analyze(failure);
        assertThat(a.getDescription()).isEqualTo("no url");
        assertThat(a.getAction()).isEqualTo("set it");
        assertThat(a.getCause()).isSameAs(failure);
    }

    @Test
    void namesBothAdaptersWhenNoneIsPresent() {
        Exception failure = new RuntimeException(new NoSuchBeanDefinitionException(SigningKeyStore.class));
        FailureAnalysis a = with().analyze(failure);
        assertThat(a.getDescription()).contains("no storage adapter", SigningKeyStore.class.getName());
        assertThat(a.getAction()).contains("auth-adapter-jpa", "auth-adapter-mongo", "spring.datasource.url");
    }

    @Test
    void leavesAMissingPortAloneWhenAnAdapterIsPresent() {
        Exception failure = new NoSuchBeanDefinitionException(SigningKeyStore.class);
        assertThat(with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(failure)).isNull();
        assertThat(with(TskStorageFailureAnalyzer.MONGO_ADAPTER).analyze(failure)).isNull();
    }

    @Test
    void leavesOtherMissingBeansAlone() {
        assertThat(with().analyze(new NoSuchBeanDefinitionException(String.class))).isNull();
        assertThat(with().analyze(new NoSuchBeanDefinitionException("someName"))).isNull();
    }

    @Test
    void asksForTheDataSourceUrlWhenTheJpaAdapterIsPresent() {
        Exception failure = new RuntimeException(new DataSourceBeanCreationException("'url' attribute is not specified"));
        FailureAnalysis a = with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(failure);
        assertThat(a.getDescription()).contains("auth-adapter-jpa", "'url' attribute is not specified");
        assertThat(a.getAction()).contains("spring.datasource.url", "JDBC driver", "mysql-connector-j");
    }

    @Test
    void leavesDataSourceFailuresAloneWithoutTheJpaAdapter() {
        assertThat(with().analyze(new DataSourceBeanCreationException("x"))).isNull();
    }

    /** Stands in for Flyway's FlywayException, matched by simple name. */
    static class FlywayException extends RuntimeException {
        FlywayException(String message) {
            super(message);
        }
    }

    @Test
    void asksForTheFlywayModuleWhenTheDatabaseIsUnsupported() {
        Exception failure = new RuntimeException(new FlywayException("Unsupported Database: Firebird 5.0"));
        FailureAnalysis a = with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(failure);
        assertThat(a.getDescription()).contains("Flyway", "Firebird");
        assertThat(a.getAction()).contains("flyway-database-", "tsk.auth.jpa.schema.placeholders");
        assertThat(with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(new FlywayException("No database found to handle jdbc:x")))
                .isNotNull();
        assertThat(with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(new FlywayException("Validate failed"))).isNull();
        assertThat(with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(new FlywayException(null))).isNull();
        assertThat(with().analyze(failure)).isNull();
    }

    /** Stands in for the Mongo driver's MongoCommandException, matched by simple name. */
    static class MongoCommandException extends RuntimeException {
        MongoCommandException(String message) {
            super(message);
        }
    }

    @Test
    void suggestsBasicCompatibilityForMongoCompatibleDatabases() {
        for (String option : new String[]{"collation", "partialFilterExpression", "expireAfterSeconds"}) {
            Exception failure = new RuntimeException(new MongoCommandException(
                    "Command failed with error 238 (NotImplemented): 'Index option \"" + option + "\" is not implemented yet'"));
            FailureAnalysis a = with(TskStorageFailureAnalyzer.MONGO_ADAPTER).analyze(failure);
            assertThat(a.getDescription()).contains(option);
            assertThat(a.getAction()).contains("tsk.auth.adapter.mongo.compatibility=basic");
            assertThat(with().analyze(failure)).isNull();
        }
        assertThat(with(TskStorageFailureAnalyzer.MONGO_ADAPTER).analyze(new MongoCommandException("collation is not supported")))
                .isNotNull();
        assertThat(with(TskStorageFailureAnalyzer.MONGO_ADAPTER).analyze(new MongoCommandException("duplicate key"))).isNull();
        assertThat(with(TskStorageFailureAnalyzer.MONGO_ADAPTER).analyze(new MongoCommandException("not implemented: $foo")))
                .isNull();
        assertThat(with(TskStorageFailureAnalyzer.MONGO_ADAPTER).analyze(new MongoCommandException(null))).isNull();
    }

    @Test
    void ignoresUnrelatedFailures() {
        assertThat(new TskStorageFailureAnalyzer().analyze(new IllegalArgumentException("x"))).isNull();
    }

    @Test
    void runsAheadOfSpringBootsAnalyzers() {
        assertThat(new TskStorageFailureAnalyzer().getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE);
    }
}
