package dev.tsk.auth.subscription.store;

import dev.tsk.auth.core.model.SubscriptionHistoryEntry;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionStore;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static dev.tsk.auth.subscription.store.JdbcPlanStore.ts;

/** {@link SubscriptionStore} on the {@code tsk_auth_subscription} and {@code tsk_auth_subscription_event} tables (migrations V22, V24). */
public class JdbcSubscriptionStore implements SubscriptionStore {

    private static final String COLS = "user_id, plan_code, plan_version, status, period_start, period_end, grace_until, "
            + "cancel_at_period_end, provider, provider_ref, last_event_at, row_version, updated_at, pending_plan_code, payment_retry_at, "
            + "trial_used";
    private static final String EVENT_COLS = "id, user_id, occurred_at, source, actor, reason, from_plan, to_plan, from_status, to_status";

    private final JdbcTemplate jdbc;

    public JdbcSubscriptionStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<SubscriptionRecord> ROW = (rs, i) -> new SubscriptionRecord(rs.getString("user_id"),
            rs.getString("plan_code"), rs.getInt("plan_version"), SubscriptionInfo.Status.valueOf(rs.getString("status")),
            instant(rs, "period_start"), instant(rs, "period_end"), instant(rs, "grace_until"), rs.getBoolean("cancel_at_period_end"),
            rs.getString("provider"), rs.getString("provider_ref"), instant(rs, "last_event_at"), rs.getLong("row_version"),
            instant(rs, "updated_at"), rs.getString("pending_plan_code"), instant(rs, "payment_retry_at"), rs.getBoolean("trial_used"));

    private static final RowMapper<SubscriptionHistoryEntry> EVENT = (rs, i) -> new SubscriptionHistoryEntry(rs.getString("id"),
            rs.getString("user_id"), instant(rs, "occurred_at"), rs.getString("source"), rs.getString("actor"), rs.getString("reason"),
            rs.getString("from_plan"), rs.getString("to_plan"), rs.getString("from_status"), rs.getString("to_status"));

    @Override
    public Optional<SubscriptionRecord> find(String userId) {
        return jdbc.query("SELECT " + COLS + " FROM tsk_auth_subscription WHERE user_id = ?", ROW, userId).stream().findFirst();
    }

    @Override
    public boolean insert(SubscriptionRecord r) {
        try {
            jdbc.update("INSERT INTO tsk_auth_subscription (" + COLS + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    r.userId(), r.planCode(), r.planVersion(), r.status().name(), ts(r.periodStart()), ts(r.periodEnd()),
                    ts(r.graceUntil()), r.cancelAtPeriodEnd(), r.provider(), r.providerRef(), ts(r.lastEventAt()), r.rowVersion(),
                    ts(r.updatedAt()), r.pendingPlanCode(), ts(r.paymentRetryAt()), r.trialUsed());
            return true;
        } catch (DuplicateKeyException e) {
            return false;
        }
    }

    @Override
    public boolean update(SubscriptionRecord r, long expectedRowVersion) {
        return jdbc.update("UPDATE tsk_auth_subscription SET plan_code = ?, plan_version = ?, status = ?, period_start = ?, "
                        + "period_end = ?, grace_until = ?, cancel_at_period_end = ?, provider = ?, provider_ref = ?, last_event_at = ?, "
                        + "row_version = ?, updated_at = ?, pending_plan_code = ?, payment_retry_at = ?, trial_used = ? "
                        + "WHERE user_id = ? AND row_version = ?",
                r.planCode(), r.planVersion(), r.status().name(), ts(r.periodStart()), ts(r.periodEnd()), ts(r.graceUntil()),
                r.cancelAtPeriodEnd(), r.provider(), r.providerRef(), ts(r.lastEventAt()), r.rowVersion(), ts(r.updatedAt()),
                r.pendingPlanCode(), ts(r.paymentRetryAt()), r.trialUsed(), r.userId(), expectedRowVersion) > 0;
    }

    @Override
    public Optional<SubscriptionRecord> findByProvider(String provider, String providerRef) {
        return jdbc.query("SELECT " + COLS + " FROM tsk_auth_subscription WHERE provider = ? AND provider_ref = ?", ROW, provider,
                providerRef).stream().findFirst();
    }

    @Override
    public List<SubscriptionRecord> findEnded(Instant before, String freePlan, int limit) {
        return jdbc.query("SELECT " + COLS + " FROM tsk_auth_subscription WHERE period_end < ? AND plan_code <> ? ORDER BY period_end",
                rs -> {
                    List<SubscriptionRecord> out = new java.util.ArrayList<>();
                    int n = 0;
                    while (rs.next() && n < Math.max(1, limit)) out.add(ROW.mapRow(rs, n++));
                    return out;
                }, ts(before), freePlan);
    }

    @Override
    public void appendHistory(SubscriptionHistoryEntry e) {
        jdbc.update("INSERT INTO tsk_auth_subscription_event (" + EVENT_COLS + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", e.id(),
                e.userId(), ts(e.at()), e.source(), e.actor(), cut(e.reason(), 500), e.fromPlan(), e.toPlan(), e.fromStatus(),
                e.toStatus());
    }

    @Override
    public List<SubscriptionHistoryEntry> history(String userId, int limit) {
        return jdbc.query("SELECT " + EVENT_COLS + " FROM tsk_auth_subscription_event WHERE user_id = ? ORDER BY occurred_at DESC",
                rs -> {
                    List<SubscriptionHistoryEntry> out = new java.util.ArrayList<>();
                    int n = 0;
                    while (rs.next() && n < Math.max(1, limit)) out.add(EVENT.mapRow(rs, n++));
                    return out;
                }, userId);
    }

    private static Instant instant(ResultSet rs, String col) throws SQLException {
        Timestamp t = rs.getTimestamp(col);
        return t == null ? null : t.toInstant();
    }

    private static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
