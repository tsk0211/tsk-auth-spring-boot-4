package dev.tsk.auth.audit.archive;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** The register in the table {@code tsk_auth_audit_archive} (migration V19 of the audit module). */
public final class JdbcArchiveRegister implements ArchiveRegister {

    private static final String TABLE = "tsk_auth_audit_archive";
    private static final String COLUMNS = "archive_month, status, row_count, first_occurred_at, last_occurred_at, file_name, location, "
            + "file_sha256, manifest_sha256, signature, signing_key_id, encryption_key_id, previous_month, previous_manifest_sha256, "
            + "rows_removed, created_at, updated_at";

    private final JdbcTemplate jdbc;

    public JdbcArchiveRegister(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public boolean claim(String month, Duration staleAfter) {
        Instant now = Instant.now();
        try {
            jdbc.update("INSERT INTO " + TABLE + " (archive_month, status, rows_removed, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    month, Status.IN_PROGRESS.name(), false, ts(now), ts(now));
            return true;
        } catch (DuplicateKeyException e) {
            return jdbc.update("UPDATE " + TABLE + " SET updated_at = ? WHERE archive_month = ? AND status = ? AND updated_at < ?",
                    ts(now), month, Status.IN_PROGRESS.name(), ts(now.minus(staleAfter))) == 1;
        }
    }

    @Override
    public Optional<Entry> find(String month) {
        List<Entry> found = jdbc.query("SELECT " + COLUMNS + " FROM " + TABLE + " WHERE archive_month = ?", (rs, n) -> read(rs), month);
        return found.stream().findFirst();
    }

    @Override
    public void complete(Entry e) {
        int updated = jdbc.update("UPDATE " + TABLE + " SET status = ?, row_count = ?, first_occurred_at = ?, last_occurred_at = ?, "
                        + "file_name = ?, location = ?, file_sha256 = ?, manifest_sha256 = ?, signature = ?, signing_key_id = ?, "
                        + "encryption_key_id = ?, previous_month = ?, previous_manifest_sha256 = ?, rows_removed = ?, updated_at = ? "
                        + "WHERE archive_month = ?",
                e.status().name(), e.rowCount(), ts(e.firstOccurredAt()), ts(e.lastOccurredAt()), e.fileName(), e.location(),
                e.fileSha256(), e.manifestSha256(), e.signature(), e.signingKeyId(), e.encryptionKeyId(), e.previousMonth(),
                e.previousManifestSha256(), e.rowsRemoved(), ts(Instant.now()), e.month());
        if (updated != 1) throw new ArchiveException("The register has no claim on " + e.month() + " to complete");
    }

    @Override
    public void markRowsRemoved(String month) {
        jdbc.update("UPDATE " + TABLE + " SET rows_removed = ?, updated_at = ? WHERE archive_month = ?", true, ts(Instant.now()), month);
    }

    @Override
    public void release(String month) {
        jdbc.update("DELETE FROM " + TABLE + " WHERE archive_month = ? AND status = ?", month, Status.IN_PROGRESS.name());
    }

    @Override
    public Optional<Entry> latestArchivedBefore(String month) {
        return jdbc.query("SELECT " + COLUMNS + " FROM " + TABLE + " WHERE archive_month < ? AND status = ? ORDER BY archive_month DESC LIMIT 1",
                (rs, n) -> read(rs), month, Status.ARCHIVED.name()).stream().findFirst();
    }

    @Override
    public List<Entry> list() {
        return jdbc.query("SELECT " + COLUMNS + " FROM " + TABLE + " ORDER BY archive_month", (rs, n) -> read(rs));
    }

    private static Entry read(ResultSet rs) throws SQLException {
        return new Entry(rs.getString("archive_month"), Status.valueOf(rs.getString("status")), rs.getLong("row_count"),
                instant(rs.getTimestamp("first_occurred_at")), instant(rs.getTimestamp("last_occurred_at")), rs.getString("file_name"),
                rs.getString("location"), rs.getString("file_sha256"), rs.getString("manifest_sha256"), rs.getString("signature"),
                rs.getString("signing_key_id"), rs.getString("encryption_key_id"), rs.getString("previous_month"),
                rs.getString("previous_manifest_sha256"), rs.getBoolean("rows_removed"), instant(rs.getTimestamp("created_at")),
                instant(rs.getTimestamp("updated_at")));
    }

    private static Timestamp ts(Instant i) {
        return i == null ? null : Timestamp.from(i);
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }
}
