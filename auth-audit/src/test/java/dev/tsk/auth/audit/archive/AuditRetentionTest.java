package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.audit.JdbcAuditEventStore;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The monthly retention cycle against a real (in-memory) database and real files: archive, verify, delete, chain, recover. */
class AuditRetentionTest {

    static KeyPair encryption;
    static KeyPair signing;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        encryption = rsa.generateKeyPair();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        signing = ec.generateKeyPair();
    }

    @TempDir
    Path dir;

    private static final Clock NOW = Clock.fixed(Instant.parse("2026-10-07T12:00:00Z"), ZoneOffset.UTC);

    private JdbcTemplate jdbc;
    private JdbcAuditEventStore store;
    private JdbcArchiveRegister register;
    private final List<AuthEvent> events = Collections.synchronizedList(new ArrayList<>());
    private final AuthEventPublisher publisher = events::add;
    private DirectorySink sink;

    @BeforeEach
    void setUp() {
        jdbc = new JdbcTemplate(new DriverManagerDataSource("jdbc:h2:mem:retention-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", ""));
        jdbc.execute("CREATE TABLE tsk_auth_audit_event (id VARCHAR(64) PRIMARY KEY, occurred_at TIMESTAMP WITH TIME ZONE NOT NULL, "
                + "event_type VARCHAR(60) NOT NULL, severity VARCHAR(12), user_id VARCHAR(100), provider VARCHAR(50), "
                + "ip_address VARCHAR(64), device_info VARCHAR(512), success BOOLEAN NOT NULL, metadata TEXT, "
                + "actor_id VARCHAR(100), actor_type VARCHAR(12), action VARCHAR(100), subject_type VARCHAR(60), subject_id VARCHAR(100), "
                + "scope_id VARCHAR(100), outcome VARCHAR(10), request_id VARCHAR(64), session_id VARCHAR(100), changes TEXT)");
        jdbc.execute("CREATE TABLE tsk_auth_audit_archive (archive_month VARCHAR(7) PRIMARY KEY, status VARCHAR(30) NOT NULL, row_count BIGINT, "
                + "first_occurred_at TIMESTAMP WITH TIME ZONE, last_occurred_at TIMESTAMP WITH TIME ZONE, file_name VARCHAR(255), "
                + "location VARCHAR(1000), file_sha256 VARCHAR(64), manifest_sha256 VARCHAR(64), signature CLOB, signing_key_id VARCHAR(200), "
                + "encryption_key_id VARCHAR(200), previous_month VARCHAR(7), previous_manifest_sha256 VARCHAR(64), "
                + "rows_removed BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMP WITH TIME ZONE NOT NULL, updated_at TIMESTAMP WITH TIME ZONE NOT NULL)");
        store = new JdbcAuditEventStore(jdbc, new ObjectMapper());
        register = new JdbcArchiveRegister(jdbc);
        sink = new DirectorySink(dir.resolve("archive"));
    }

    private void rows(String month, int n) {
        Instant start = YearMonth.parse(month).atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();
        for (int i = 0; i < n; i++) {
            String id = month + "-" + String.format("%04d", i);
            store.record(new AuditEntry(id, start.plusSeconds(3600L * i), "USER_DELETED", "CRITICAL", "U" + i, "ADMIN", "203.0.113.9",
                    "Chrome", true, Map.of("by", "A1"), "A1", "USER", "user.deleted", "user", "U" + i, null, "SUCCESS", "req-" + i, null, List.of()));
        }
    }

    private long rowsIn(String month) {
        return store.find(new AuditQuery(null, null, YearMonth.parse(month).atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant(),
                YearMonth.parse(month).plusMonths(1).atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant(), 0, 1)).total();
    }

    private AuditArchiver.Destination destination(AuditArchiveSink s, AuditSigner signer) {
        return new AuditArchiver.Destination(signer, encryption.getPublic(), "enc-1", s, signing.getPublic(), dir.resolve("work"), 2048);
    }

    private AuditSigner signer() {
        return new LocalKeySigner(signing.getPrivate(), "sign-1");
    }

    private AuditRetentionJob job(AuditArchiver archiver, int months) {
        return new AuditRetentionJob(store, archiver, months, Duration.ofMillis(10), Duration.ofSeconds(1), NOW);
    }

    private AuditArchiver archiver(AuditArchiveSink s, AuditSigner signer) {
        try {
            Files.createDirectories(dir.resolve("work"));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        return new AuditArchiver(store, register, destination(s, signer), publisher);
    }

    // ── the cycle ───────────────────────────────────────────────────────────────

    @Test
    void oldMonthsAreArchivedEncryptedSignedChainedAndRemovedFromTheTable() throws Exception {
        rows("2023-01", 30);
        rows("2023-02", 20);
        rows("2026-09", 7);   // inside the window
        rows("2026-10", 3);

        List<String> done = job(archiver(sink, signer()), 12).runOnce();

        assertThat(done).containsExactly("2023-01:ARCHIVED", "2023-02:ARCHIVED");
        assertThat(rowsIn("2023-01")).isZero();
        assertThat(rowsIn("2023-02")).isZero();
        assertThat(rowsIn("2026-09")).isEqualTo(7);
        assertThat(rowsIn("2026-10")).isEqualTo(3);

        ArchiveRegister.Entry jan = register.find("2023-01").orElseThrow();
        ArchiveRegister.Entry feb = register.find("2023-02").orElseThrow();
        assertThat(jan.status()).isEqualTo(ArchiveRegister.Status.ARCHIVED);
        assertThat(jan.rowsRemoved()).isTrue();
        assertThat(jan.rowCount()).isEqualTo(30);
        assertThat(feb.rowCount()).isEqualTo(20);
        assertThat(jan.previousManifestSha256()).isNull();
        assertThat(feb.previousManifestSha256()).as("February is chained to January").isEqualTo(jan.manifestSha256());
        assertThat(feb.previousMonth()).isEqualTo("2023-01");

        // the files: where the register says, intact, signed by the vault key, and readable only with the private key
        Path janFile = Path.of(jan.location());
        assertThat(janFile).exists();
        assertThat(ArchiveReader.verify(janFile, signing.getPublic(), jan.fileSha256(), jan.manifestSha256()).problems()).isEmpty();
        assertThat(ArchiveReader.verify(Path.of(feb.location()), signing.getPublic(), feb.fileSha256(), feb.manifestSha256()).valid()).isTrue();
        List<String> lines = new ArrayList<>();
        ArchiveReader.read(janFile, encryption.getPrivate(), signing.getPublic(), lines::add);
        assertThat(lines).hasSize(30);
        assertThat(lines.get(0)).contains("2023-01-0029").contains("user.deleted");   // newest first

        // the work folder is clean and a success event is on record for each month
        try (var left = Files.list(dir.resolve("work"))) {
            assertThat(left.toList()).isEmpty();
        }
        assertThat(events).filteredOn(e -> e.type() == EventType.AUDIT_ARCHIVED && e.success()).hasSize(2);
        assertThat(events.get(0).metadata()).containsEntry("month", "2023-01").containsEntry("rows", "30").containsKey("fileSha256");
    }

    @Test
    void nothingInsideTheWindowIsTouched() {
        rows("2026-09", 5);
        rows("2025-11", 5);   // 11 months back: kept with a 12 month window

        List<String> done = job(archiver(sink, signer()), 12).runOnce();

        assertThat(done).isEmpty();
        assertThat(rowsIn("2025-11")).isEqualTo(5);
        assertThat(register.list()).isEmpty();
    }

    @Test
    void theWindowIsTheCurrentMonthPlusTheConfiguredNumberBefore() {
        assertThat(job(archiver(sink, signer()), 36).oldestMonthKept()).isEqualTo(YearMonth.of(2023, 10));
        assertThat(job(archiver(sink, signer()), 1).oldestMonthKept()).isEqualTo(YearMonth.of(2026, 9));
        assertThatThrownBy(() -> job(archiver(sink, signer()), 0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void withoutABackupTheMonthIsDeletedButItsCountAndHashAreKept() {
        rows("2023-01", 12);
        AuditArchiver deleting = new AuditArchiver(store, register, null, publisher);

        List<String> done = job(deleting, 12).runOnce();

        assertThat(done).containsExactly("2023-01:DELETED_WITHOUT_BACKUP");
        assertThat(rowsIn("2023-01")).isZero();
        ArchiveRegister.Entry e = register.find("2023-01").orElseThrow();
        assertThat(e.status()).isEqualTo(ArchiveRegister.Status.DELETED_WITHOUT_BACKUP);
        assertThat(e.rowCount()).isEqualTo(12);
        assertThat(e.fileSha256()).hasSize(64);
        assertThat(e.location()).isNull();
        assertThat(e.rowsRemoved()).isTrue();
        assertThat(events.get(0).metadata()).containsEntry("backup", "none");
        assertThat(dir.resolve("archive")).isEmptyDirectory();
    }

    @Test
    void aRunTwiceDoesNothingTheSecondTime() {
        rows("2023-01", 5);
        AuditRetentionJob job = job(archiver(sink, signer()), 12);

        assertThat(job.runOnce()).hasSize(1);
        assertThat(job.runOnce()).isEmpty();
        assertThat(register.list()).hasSize(1);
    }

    // ── when something goes wrong, nothing is lost ──────────────────────────────

    @Test
    void aStoreThatFailsLeavesTheMonthInTheTableAndItIsRetriedInOrder() {
        rows("2023-01", 10);
        rows("2023-02", 10);
        AtomicInteger failures = new AtomicInteger(1);
        AuditArchiveSink flaky = new AuditArchiveSink() {
            @Override public String kind() { return "flaky"; }
            @Override public String store(Path file, String name) {
                if (failures.getAndDecrement() > 0) throw new ArchiveException("the bucket is unreachable");
                return sink.store(file, name);
            }
            @Override public boolean exists(String name, long size) { return sink.exists(name, size); }
        };
        AuditRetentionJob job = job(archiver(flaky, signer()), 12);

        assertThatThrownBy(job::runOnce).isInstanceOf(ArchiveException.class).hasMessageContaining("unreachable");

        assertThat(rowsIn("2023-01")).as("January is still in the table").isEqualTo(10);
        assertThat(rowsIn("2023-02")).as("February was not started ahead of January").isEqualTo(10);
        assertThat(register.list()).as("no claim is left behind").isEmpty();
        assertThat(events).filteredOn(e -> e.type() == EventType.AUDIT_ARCHIVED && !e.success()).hasSize(1);
        assertThat(events.get(0).metadata().get("error")).contains("unreachable");

        assertThat(job.runOnce()).containsExactly("2023-01:ARCHIVED", "2023-02:ARCHIVED");
        assertThat(register.find("2023-02").orElseThrow().previousManifestSha256()).isEqualTo(register.find("2023-01").orElseThrow().manifestSha256());
    }

    @Test
    void aVaultThatCannotSignLeavesEverythingInPlace() {
        rows("2023-01", 10);
        AuditSigner down = new AuditSigner() {
            @Override public String keyId() { return "sign-1"; }
            @Override public String algorithm() { return "SHA256withECDSA"; }
            @Override public byte[] sign(byte[] data) { throw new ArchiveException("Vault refused to sign (HTTP 503)"); }
        };

        assertThatThrownBy(() -> job(archiver(sink, down), 12).runOnce()).hasMessageContaining("Vault");

        assertThat(rowsIn("2023-01")).isEqualTo(10);
        assertThat(dir.resolve("archive")).isEmptyDirectory();
        assertThat(register.list()).isEmpty();
    }

    @Test
    void aSignatureThatDoesNotMatchTheConfiguredPublicKeyIsRefusedBeforeAnythingIsDeleted() throws Exception {
        rows("2023-01", 10);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        AuditSigner wrongKey = new LocalKeySigner(ec.generateKeyPair().getPrivate(), "someone-elses");

        assertThatThrownBy(() -> job(archiver(sink, wrongKey), 12).runOnce()).hasMessageContaining("does not verify");

        assertThat(rowsIn("2023-01")).isEqualTo(10);
        assertThat(dir.resolve("archive")).isEmptyDirectory();
    }

    @Test
    void aCrashBetweenStoringAndDeletingIsFinishedOnTheNextRunWithoutASecondArchive() throws Exception {
        rows("2023-01", 10);
        AuditEventStore crashing = new DelegatingStore(store) {
            boolean crashed;
            @Override public long purgeRange(Instant from, Instant to) {
                if (!crashed) {
                    crashed = true;
                    throw new IllegalStateException("the process died here");
                }
                return super.purgeRange(from, to);
            }
        };
        AuditArchiver archiver = new AuditArchiver(crashing, register, destination(sink, signer()), publisher);
        AuditRetentionJob job = new AuditRetentionJob(crashing, archiver, 12, Duration.ofMillis(10), Duration.ofSeconds(1), NOW);

        assertThatThrownBy(job::runOnce).hasMessageContaining("died");
        ArchiveRegister.Entry afterCrash = register.find("2023-01").orElseThrow();
        assertThat(afterCrash.status()).isEqualTo(ArchiveRegister.Status.ARCHIVED);
        assertThat(afterCrash.rowsRemoved()).isFalse();
        assertThat(rowsIn("2023-01")).isEqualTo(10);   // the archive exists and the rows too: nothing lost, only unfinished
        String file = afterCrash.location();

        assertThat(job.runOnce()).containsExactly("2023-01:RESUMED_REMOVAL");

        assertThat(rowsIn("2023-01")).isZero();
        assertThat(register.find("2023-01").orElseThrow().rowsRemoved()).isTrue();
        assertThat(register.find("2023-01").orElseThrow().location()).as("the same file, not a second archive").isEqualTo(file);
    }

    @Test
    void aRegisterThatDisagreesWithTheTableStopsTheDeletion() {
        rows("2023-01", 10);
        AuditRetentionJob job = job(archiver(sink, signer()), 12);
        job.runOnce();
        rows("2023-01", 10);   // the month fills up again after it was archived (it should be impossible)
        jdbc.update("UPDATE tsk_auth_audit_archive SET rows_removed = FALSE WHERE archive_month = '2023-01'");
        jdbc.update("UPDATE tsk_auth_audit_archive SET row_count = 3 WHERE archive_month = '2023-01'");

        assertThatThrownBy(job::runOnce).hasMessageContaining("nothing was deleted");
        assertThat(rowsIn("2023-01")).isEqualTo(10);
    }

    @Test
    void aMonthThatChangesWhileItIsBeingArchivedIsNotDeleted() {
        rows("2023-01", 10);
        AuditEventStore lying = new DelegatingStore(store) {
            @Override public PageResult<AuditEntry> find(AuditQuery q) {
                PageResult<AuditEntry> r = super.find(q);
                return new PageResult<>(r.items(), r.page(), r.size(), r.total() + 1);   // the count it saw before streaming
            }
        };
        AuditArchiver archiver = new AuditArchiver(lying, register, destination(sink, signer()), publisher);

        assertThatThrownBy(() -> archiver.archive(YearMonth.of(2023, 1))).hasMessageContaining("changed while");

        assertThat(rowsIn("2023-01")).isEqualTo(10);
        assertThat(register.list()).isEmpty();
    }

    // ── several instances ───────────────────────────────────────────────────────

    @Test
    void anInstanceThatFindsTheMonthClaimedLeavesItAlone_andAStaleClaimIsTakenOver() {
        rows("2023-01", 10);
        assertThat(register.claim("2023-01", Duration.ofHours(2))).isTrue();

        assertThat(archiver(sink, signer()).archive(YearMonth.of(2023, 1))).isEqualTo(AuditArchiver.Outcome.NOTHING_TO_DO);
        assertThat(rowsIn("2023-01")).isEqualTo(10);

        jdbc.update("UPDATE tsk_auth_audit_archive SET updated_at = ? WHERE archive_month = '2023-01'", java.sql.Timestamp.from(Instant.now().minus(Duration.ofHours(5))));
        assertThat(archiver(sink, signer()).archive(YearMonth.of(2023, 1))).isEqualTo(AuditArchiver.Outcome.ARCHIVED);
        assertThat(rowsIn("2023-01")).isZero();
    }

    // ── the schedule ────────────────────────────────────────────────────────────

    @Test
    void theScheduleRunsTheCheckInTheBackground() throws Exception {
        rows("2023-01", 4);
        AuditRetentionJob job = job(archiver(sink, signer()), 12);
        job.start();
        try {
            long deadline = System.currentTimeMillis() + 10_000;
            while (rowsIn("2023-01") > 0 && System.currentTimeMillis() < deadline) Thread.sleep(50);
            assertThat(rowsIn("2023-01")).isZero();
        } finally {
            job.stop();
        }
    }

    /** A store that passes everything on; tests override the one call they want to change. */
    private static class DelegatingStore implements AuditEventStore {
        private final AuditEventStore delegate;
        DelegatingStore(AuditEventStore delegate) { this.delegate = delegate; }
        @Override public void record(AuditEntry entry) { delegate.record(entry); }
        @Override public PageResult<AuditEntry> find(AuditQuery query) { return delegate.find(query); }
        @Override public List<AuditEntry> findAfter(AuditQuery query, Instant t, String id, int limit) { return delegate.findAfter(query, t, id, limit); }
        @Override public long purgeRange(Instant from, Instant toExclusive) { return delegate.purgeRange(from, toExclusive); }
        @Override public java.util.Optional<Instant> oldestOccurredAt() { return delegate.oldestOccurredAt(); }
    }
}
