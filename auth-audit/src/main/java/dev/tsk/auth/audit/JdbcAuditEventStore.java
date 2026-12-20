package dev.tsk.auth.audit;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** The audit trail in the table {@code tsk_auth_audit_event} (created by the JPA adapter's migrations). Insert and read only (and the optional retention purge). */
// Queries join only the constant TABLE and COLUMNS and a WHERE clause built from fixed column names; every
// value is a bound ? parameter.
@SuppressWarnings("java:S2077")
public class JdbcAuditEventStore implements AuditEventStore {

    private static final String TABLE = "tsk_auth_audit_event";
    private static final TypeReference<Map<String, String>> MAP = new TypeReference<>() { };
    private static final TypeReference<List<AuditChange>> CHANGES = new TypeReference<>() { };
    private static final String COLUMNS = "id, occurred_at, event_type, severity, user_id, provider, ip_address, device_info, success, "
            + "metadata, actor_id, actor_type, action, subject_type, subject_id, scope_id, outcome, request_id, session_id, changes";
    private static final String INSERT = "INSERT INTO " + TABLE + " (" + COLUMNS + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;

    public JdbcAuditEventStore(JdbcTemplate jdbc, ObjectMapper mapper) {
        this.jdbc = jdbc;
        this.mapper = mapper;
    }

    @Override
    public void record(AuditEntry e) {
        jdbc.update(INSERT, args(e));
    }

    @Override
    public void recordAll(List<AuditEntry> entries) {
        if (entries.isEmpty()) return;
        jdbc.batchUpdate(INSERT, entries.stream().map(this::args).toList());
    }

    private Object[] args(AuditEntry e) {
        return new Object[] {e.id(), Timestamp.from(e.occurredAt()), cut(e.type(), 60), cut(e.severity(), 12), cut(e.userId(), 100),
                cut(e.provider(), 50), cut(e.ipAddress(), 64), cut(e.deviceInfo(), 512), e.success(),
                json(e.metadata().isEmpty() ? null : e.metadata()), cut(e.actorId(), 100), cut(e.actorType(), 12),
                cut(e.action(), 100), cut(e.subjectType(), 60), cut(e.subjectId(), 100), cut(e.scopeId(), 100),
                cut(e.outcome(), 10), cut(e.requestId(), 64), cut(e.sessionId(), 100), json(e.changes().isEmpty() ? null : e.changes())};
    }

    @Override
    public PageResult<AuditEntry> find(AuditQuery q) {
        List<Object> args = new ArrayList<>();
        String where = where(q, args);
        Long total = jdbc.queryForObject("SELECT COUNT(*) FROM " + TABLE + where, Long.class, args.toArray());
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(q.size());
        pageArgs.add((long) q.page() * q.size());
        List<AuditEntry> items = jdbc.query("SELECT " + COLUMNS + " FROM " + TABLE + where
                + " ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?", (rs, n) -> read(rs), pageArgs.toArray());
        return new PageResult<>(items, q.page(), q.size(), total == null ? 0 : total);
    }

    @Override
    public List<AuditEntry> findAfter(AuditQuery q, Instant afterTime, String afterId, int limit) {
        List<Object> args = new ArrayList<>();
        StringBuilder where = new StringBuilder(where(q, args));
        if (afterTime != null && afterId != null) {
            where.append(" AND (occurred_at < ? OR (occurred_at = ? AND id < ?))");
            args.add(Timestamp.from(afterTime));
            args.add(Timestamp.from(afterTime));
            args.add(afterId);
        }
        args.add(limit);
        return jdbc.query("SELECT " + COLUMNS + " FROM " + TABLE + where + " ORDER BY occurred_at DESC, id DESC LIMIT ?",
                (rs, n) -> read(rs), args.toArray());
    }

    @Override
    public long purgeRange(Instant from, Instant toExclusive) {
        return jdbc.update("DELETE FROM " + TABLE + " WHERE occurred_at >= ? AND occurred_at < ?", Timestamp.from(from), Timestamp.from(toExclusive));
    }

    @Override
    public java.util.Optional<Instant> oldestOccurredAt() {
        Timestamp oldest = jdbc.queryForObject("SELECT MIN(occurred_at) FROM " + TABLE, Timestamp.class);
        return java.util.Optional.ofNullable(oldest).map(Timestamp::toInstant);
    }

    private static String where(AuditQuery q, List<Object> args) {
        StringBuilder where = new StringBuilder(" WHERE 1 = 1");
        eq(where, args, "event_type", q.type());
        eq(where, args, "user_id", q.userId());
        eq(where, args, "actor_id", q.actorId());
        eq(where, args, "subject_type", q.subjectType());
        eq(where, args, "subject_id", q.subjectId());
        eq(where, args, "scope_id", q.scopeId());
        eq(where, args, "action", q.action());
        eq(where, args, "outcome", q.outcome());
        if (present(q.involving())) {
            where.append(" AND (actor_id = ? OR user_id = ? OR subject_id = ?)");
            args.add(q.involving());
            args.add(q.involving());
            args.add(q.involving());
        }
        if (q.from() != null) { where.append(" AND occurred_at >= ?"); args.add(Timestamp.from(q.from())); }
        if (q.to() != null) { where.append(" AND occurred_at < ?"); args.add(Timestamp.from(q.to())); }
        return where.toString();
    }

    private static void eq(StringBuilder where, List<Object> args, String column, String value) {
        if (present(value)) {
            where.append(" AND ").append(column).append(" = ?");
            args.add(value);
        }
    }

    private static boolean present(String value) {
        return value != null && !value.isBlank();
    }

    private AuditEntry read(java.sql.ResultSet rs) throws java.sql.SQLException {
        boolean success = rs.getBoolean("success");
        String outcome = rs.getString("outcome");
        return new AuditEntry(rs.getString("id"), rs.getTimestamp("occurred_at").toInstant(), rs.getString("event_type"),
                rs.getString("severity"), rs.getString("user_id"), rs.getString("provider"), rs.getString("ip_address"),
                rs.getString("device_info"), success, parse(rs.getString("metadata")), rs.getString("actor_id"),
                rs.getString("actor_type"), rs.getString("action"), rs.getString("subject_type"), rs.getString("subject_id"),
                rs.getString("scope_id"), outcome != null ? outcome : success ? "SUCCESS" : "FAILED", rs.getString("request_id"),
                rs.getString("session_id"), parseChanges(rs.getString("changes")));
    }

    private String json(Object value) {
        if (value == null) return null;
        try {
            return mapper.writeValueAsString(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private Map<String, String> parse(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, MAP);
        } catch (Exception e) {
            return Map.of("unreadableMetadata", "true");
        }
    }

    private List<AuditChange> parseChanges(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json, CHANGES);
        } catch (Exception e) {
            return List.of();
        }
    }

    private static String cut(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
