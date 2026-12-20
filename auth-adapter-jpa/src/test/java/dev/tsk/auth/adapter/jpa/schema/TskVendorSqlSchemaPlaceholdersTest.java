package dev.tsk.auth.adapter.jpa.schema;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.sql.DataSource;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskVendorSqlSchemaPlaceholdersTest {

    private static DataSource h2() {
        return new DriverManagerDataSource("jdbc:h2:mem:placeholders;DB_CLOSE_DELAY=-1", "sa", "");
    }

    @Test
    void picksValuesByProductName() {
        assertThat(TskVendorSqlSchemaPlaceholders.forProduct("MySQL")).isSameAs(TskVendorSqlSchemaPlaceholders.MYSQL_VALUES);
        assertThat(TskVendorSqlSchemaPlaceholders.forProduct("MariaDB")).isSameAs(TskVendorSqlSchemaPlaceholders.MYSQL_VALUES);
        assertThat(TskVendorSqlSchemaPlaceholders.forProduct("H2")).isSameAs(TskVendorSqlSchemaPlaceholders.H2_VALUES);
        assertThat(TskVendorSqlSchemaPlaceholders.forProduct("PostgreSQL")).isSameAs(TskVendorSqlSchemaPlaceholders.STANDARD_VALUES);
        assertThat(TskVendorSqlSchemaPlaceholders.forProduct(null)).isSameAs(TskVendorSqlSchemaPlaceholders.STANDARD_VALUES);
    }

    @Test
    void everyVendorFillsEveryPlaceholder() {
        for (Map<String, String> m : new Map[]{TskVendorSqlSchemaPlaceholders.STANDARD_VALUES,
                TskVendorSqlSchemaPlaceholders.MYSQL_VALUES, TskVendorSqlSchemaPlaceholders.H2_VALUES}) {
            assertThat(m).containsOnlyKeys(TskSqlSchemaPlaceholders.TIMESTAMP, TskSqlSchemaPlaceholders.TEXT,
                    TskSqlSchemaPlaceholders.NOW, TskSqlSchemaPlaceholders.LOWER_OPEN, TskSqlSchemaPlaceholders.LOWER_CLOSE);
        }
    }

    @Test
    void readsTheProductFromTheDataSource() {
        assertThat(new TskVendorSqlSchemaPlaceholders().placeholders(h2()))
                .containsEntry(TskSqlSchemaPlaceholders.TEXT, "CHARACTER LARGE OBJECT");
    }

    @Test
    void overridesWin() {
        Map<String, String> values = new TskVendorSqlSchemaPlaceholders(Map.of(TskSqlSchemaPlaceholders.TEXT, "LONGTEXT"))
                .placeholders(h2());
        assertThat(values).containsEntry(TskSqlSchemaPlaceholders.TEXT, "LONGTEXT")
                .containsEntry(TskSqlSchemaPlaceholders.LOWER_OPEN, "");
    }

    @Test
    void reportsAnUnreachableDatabase() {
        DataSource broken = new DriverManagerDataSource("jdbc:h2:tcp://127.0.0.1:1/none", "sa", "");
        assertThatThrownBy(() -> new TskVendorSqlSchemaPlaceholders().placeholders(broken))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("product name");
    }
}
