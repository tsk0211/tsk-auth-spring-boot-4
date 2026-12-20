package dev.tsk.auth.adapter.jpa.schema;

import org.springframework.jdbc.support.JdbcUtils;
import org.springframework.jdbc.support.MetaDataAccessException;

import javax.sql.DataSource;
import java.sql.DatabaseMetaData;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Picks the placeholder values from the database's product name: MySQL and MariaDB, H2, and the SQL standard forms for
 * every other database (PostgreSQL included). Values given in {@code overrides} win over the built-in ones.
 */
public class TskVendorSqlSchemaPlaceholders implements TskSqlSchemaPlaceholders {

    /** SQL standard forms, used by PostgreSQL and by any database not listed below. */
    public static final Map<String, String> STANDARD_VALUES = Map.of(
            TIMESTAMP, "TIMESTAMP WITH TIME ZONE",
            TEXT, "TEXT",
            NOW, "CURRENT_TIMESTAMP",
            LOWER_OPEN, "LOWER(",
            LOWER_CLOSE, ")");

    /** MySQL and MariaDB: no time zone type, and an expression index needs its own brackets. */
    public static final Map<String, String> MYSQL_VALUES = Map.of(
            TIMESTAMP, "DATETIME(6)",
            TEXT, "TEXT",
            NOW, "CURRENT_TIMESTAMP(6)",
            LOWER_OPEN, "(LOWER(",
            LOWER_CLOSE, "))");

    /** H2: long text is a character large object, and there is no expression index (the plain column is used). */
    public static final Map<String, String> H2_VALUES = Map.of(
            TIMESTAMP, "TIMESTAMP WITH TIME ZONE",
            TEXT, "CHARACTER LARGE OBJECT",
            NOW, "CURRENT_TIMESTAMP",
            LOWER_OPEN, "",
            LOWER_CLOSE, "");

    private final Map<String, String> overrides;

    public TskVendorSqlSchemaPlaceholders() {
        this(Map.of());
    }

    public TskVendorSqlSchemaPlaceholders(Map<String, String> overrides) {
        this.overrides = Map.copyOf(overrides);
    }

    @Override
    public Map<String, String> placeholders(DataSource dataSource) {
        Map<String, String> values = new HashMap<>(forProduct(productName(dataSource)));
        values.putAll(overrides);
        return values;
    }

    /** The built-in values for a database product name, as JDBC reports it. */
    static Map<String, String> forProduct(String productName) {
        String name = productName == null ? "" : productName.toLowerCase(Locale.ROOT);
        if (name.contains("mysql") || name.contains("mariadb")) {
            return MYSQL_VALUES;
        }
        if (name.equals("h2")) {
            return H2_VALUES;
        }
        return STANDARD_VALUES;
    }

    private static String productName(DataSource dataSource) {
        try {
            return JdbcUtils.extractDatabaseMetaData(dataSource, DatabaseMetaData::getDatabaseProductName);
        } catch (MetaDataAccessException e) {
            throw new IllegalStateException("[tsk-auth] Could not read the database product name for the migrations", e);
        }
    }
}
