package dev.tsk.auth.adapter.jpa.schema;

import javax.sql.DataSource;
import java.util.Map;

/**
 * The values put into the tsk-auth SQL migrations in place of their placeholders. The migrations are one set of plain
 * SQL for every database; only a few column types and one index form differ between databases, and those are written as
 * placeholders:
 * <ul>
 *   <li>{@code tsk_timestamp}: a point in time (for example {@code TIMESTAMP WITH TIME ZONE}, or {@code DATETIME(6)} on
 *       MySQL);</li>
 *   <li>{@code tsk_text}: long text (for example {@code TEXT}, or {@code CHARACTER LARGE OBJECT} on H2);</li>
 *   <li>{@code tsk_now}: the current time as a column default;</li>
 *   <li>{@code tsk_lower_open} / {@code tsk_lower_close}: what goes around a column in a case-insensitive unique
 *       index.</li>
 * </ul>
 * Declare a bean of this type to support another database, or override single values with
 * {@code tsk.auth.jpa.schema.placeholders.<name>}.
 */
public interface TskSqlSchemaPlaceholders {

    /** Placeholder names, as written in the migrations as {@code ${name}}. */
    String TIMESTAMP = "tsk_timestamp";
    String TEXT = "tsk_text";
    String NOW = "tsk_now";
    String LOWER_OPEN = "tsk_lower_open";
    String LOWER_CLOSE = "tsk_lower_close";

    /**
     * @param dataSource the database the migrations will run against
     * @return every placeholder name with its value for that database
     */
    Map<String, String> placeholders(DataSource dataSource);
}
