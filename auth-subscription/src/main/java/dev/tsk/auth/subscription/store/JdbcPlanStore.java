package dev.tsk.auth.subscription.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.port.PlanStore;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.support.TransactionTemplate;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** {@link PlanStore} on the {@code tsk_auth_plan} and {@code tsk_auth_plan_version} tables (migration V22). */
public class JdbcPlanStore implements PlanStore {

    private static final String PLAN_COLS = "code, status, current_version, updated_at";
    private static final String VERSION_COLS = "code, version, limits, prices, created_by, created_at";

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final PlanJson json;

    /** {@code tx} may be {@code null}: the two writes of a create or a new version then run without a shared transaction. */
    public JdbcPlanStore(JdbcTemplate jdbc, TransactionTemplate tx, ObjectMapper mapper) {
        this.jdbc = jdbc;
        this.tx = tx;
        this.json = new PlanJson(mapper);
    }

    private final RowMapper<PlanRecord> planRow = (rs, i) -> new PlanRecord(rs.getString("code"),
            PlanStatus.valueOf(rs.getString("status")), rs.getInt("current_version"), rs.getTimestamp("updated_at").toInstant());

    private final RowMapper<PlanVersion> versionRow = (rs, i) -> new PlanVersion(rs.getString("code"), rs.getInt("version"),
            json().limits(rs.getString("limits")), json().prices(rs.getString("prices")), rs.getString("created_by"),
            rs.getTimestamp("created_at").toInstant());

    @Override
    public List<PlanRecord> list() {
        return jdbc.query("SELECT " + PLAN_COLS + " FROM tsk_auth_plan ORDER BY code", planRow);
    }

    @Override
    public Optional<PlanRecord> find(String code) {
        return jdbc.query("SELECT " + PLAN_COLS + " FROM tsk_auth_plan WHERE code = ?", planRow, code).stream().findFirst();
    }

    @Override
    public boolean create(PlanRecord plan, PlanVersion first) {
        try {
            return inTx(() -> {
                jdbc.update("INSERT INTO tsk_auth_plan (" + PLAN_COLS + ") VALUES (?, ?, ?, ?)", plan.code(), plan.status().name(),
                        first.version(), ts(plan.updatedAt()));
                insertVersion(first);
                return true;
            });
        } catch (DuplicateKeyException e) {
            return false;
        }
    }

    @Override
    public boolean addVersion(PlanVersion next, int expectedCurrent) {
        try {
            return inTx(() -> {
                int moved = jdbc.update("UPDATE tsk_auth_plan SET current_version = ?, updated_at = ? WHERE code = ? AND current_version = ?",
                        next.version(), ts(next.createdAt()), next.code(), expectedCurrent);
                if (moved == 0) return false;
                insertVersion(next);
                return true;
            });
        } catch (DuplicateKeyException e) {
            return false;
        }
    }

    @Override
    public boolean setStatus(String code, PlanStatus status) {
        return jdbc.update("UPDATE tsk_auth_plan SET status = ?, updated_at = ? WHERE code = ?", status.name(),
                ts(Instant.now()), code) > 0;
    }

    @Override
    public Optional<PlanVersion> findVersion(String code, int version) {
        return jdbc.query("SELECT " + VERSION_COLS + " FROM tsk_auth_plan_version WHERE code = ? AND version = ?", versionRow,
                code, version).stream().findFirst();
    }

    @Override
    public List<PlanVersion> versions(String code) {
        return jdbc.query("SELECT " + VERSION_COLS + " FROM tsk_auth_plan_version WHERE code = ? ORDER BY version DESC",
                versionRow, code);
    }

    private void insertVersion(PlanVersion v) {
        jdbc.update("INSERT INTO tsk_auth_plan_version (" + VERSION_COLS + ") VALUES (?, ?, ?, ?, ?, ?)", v.code(), v.version(),
                json.write(v.limits()), json.write(v.prices()), v.createdBy(), ts(v.createdAt()));
    }

    private boolean inTx(java.util.function.Supplier<Boolean> work) {
        if (tx == null) return work.get();
        Boolean done = tx.execute(status -> {
            boolean ok = work.get();
            if (!ok) status.setRollbackOnly();
            return ok;
        });
        return Boolean.TRUE.equals(done);
    }

    private PlanJson json() {
        return json;
    }

    static Timestamp ts(Instant i) {
        return i == null ? null : Timestamp.from(i);
    }
}
