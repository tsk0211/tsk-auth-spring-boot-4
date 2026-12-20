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
        assertThat(a.getDescription()).contains("PostgreSQL", "'url' attribute is not specified");
        assertThat(a.getAction()).contains("spring.datasource.url", "org.postgresql:postgresql");
    }

    @Test
    void leavesDataSourceFailuresAloneWithoutTheJpaAdapter() {
        assertThat(with().analyze(new DataSourceBeanCreationException("x"))).isNull();
    }

    @Test
    void asksForPostgresWhenTheJpaAdapterRunsOnH2() {
        Exception failure = new RuntimeException(new org.h2.jdbc.JdbcSQLNonTransientException(
                "Unknown data type: \"TIMESTAMPTZ\"", "sql", "42S22", 0, null, ""));
        FailureAnalysis a = with(TskStorageFailureAnalyzer.JPA_ADAPTER).analyze(failure);
        assertThat(a.getDescription()).contains("needs PostgreSQL", "H2", "TIMESTAMPTZ");
        assertThat(a.getAction()).contains("jdbc:postgresql", "test scope");
        assertThat(with().analyze(failure)).isNull();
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
