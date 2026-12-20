package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.core.bloom.BloomConfig;
import dev.tsk.auth.core.bloom.BloomFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.Arrays;

/**
 * A Bloom filter kept in a table, one row per bit that is set ({@code tsk_auth_bloom_bit}, created by the JPA adapter's
 * migration). It is shared by every instance and survives restarts, and needs nothing but the database you already have.
 *
 * <p>Cost: a set bit is a row, so n items take about {@code n * k} rows (a million names, 7 hashes: up to 7 million small
 * rows), and each question is one indexed query on that table instead of one on the users table. That makes it the
 * choice for deployments that have neither Redis nor a single instance; with Redis or one instance, prefer those.
 *
 * <p>Fails safe like the others: a database error answers "maybe" and is logged.
 */
public class JdbcBloomFilter implements BloomFilter {

    private static final Logger log = LoggerFactory.getLogger(JdbcBloomFilter.class);
    static final String TABLE = "tsk_auth_bloom_bit";

    private final JdbcTemplate jdbc;
    private final BloomConfig config;
    private final String name;

    public JdbcBloomFilter(JdbcTemplate jdbc, String name, BloomConfig config) {
        this.jdbc = jdbc;
        this.config = config;
        // size and k are part of the name for the same reason as in the Redis key
        this.name = name + ":" + config.bits() + ":" + config.hashes();
    }

    @Override
    public void add(String item) {
        try {
            for (long position : distinct(item)) {
                try {
                    jdbc.update("INSERT INTO " + TABLE + " (filter_name, bit_index) SELECT ?, ? WHERE NOT EXISTS ("
                            + "SELECT 1 FROM " + TABLE + " WHERE filter_name = ? AND bit_index = ?)", name, position, name, position);
                } catch (DuplicateKeyException alreadySet) {
                    // another instance set the same bit between the check and the insert: it is set, which is what we wanted
                }
            }
        } catch (DataAccessException e) {
            log.warn("[tsk-auth/bloom] Database add failed, the filter may miss this item: {}", e.getClass().getSimpleName());
        }
    }

    @Override
    public boolean mightContain(String item) {
        try {
            long[] positions = distinct(item);
            StringBuilder marks = new StringBuilder();
            Object[] arguments = new Object[positions.length + 1];
            arguments[0] = name;
            for (int i = 0; i < positions.length; i++) {
                marks.append(i == 0 ? "?" : ", ?");
                arguments[i + 1] = positions[i];
            }
            Integer set = jdbc.queryForObject("SELECT COUNT(*) FROM " + TABLE + " WHERE filter_name = ? AND bit_index IN ("
                    + marks + ")", Integer.class, arguments);
            return set == null || set == positions.length;
        } catch (DataAccessException e) {
            log.warn("[tsk-auth/bloom] Database test failed, answering 'maybe' so the real lookup decides: {}", e.getClass().getSimpleName());
            return true;
        }
    }

    /** k positions can coincide; the table holds each bit once. */
    private long[] distinct(String item) {
        return Arrays.stream(config.positions(item)).distinct().toArray();
    }

    @Override
    public String describe() {
        return "database(filter=" + name + ")";
    }
}
