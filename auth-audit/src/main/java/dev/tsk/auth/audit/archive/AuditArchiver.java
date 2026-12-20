package dev.tsk.auth.audit.archive;

import dev.tsk.auth.audit.AuditRows;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Moves one month out of the audit table, safely. The order is what makes it safe:
 *
 * <ol>
 *   <li>claim the month in the register (a second instance, or a rerun after a crash, never works on it at the same time);</li>
 *   <li>write the encrypted, signed archive to a work folder and check it (row count, signature if the public key is known);</li>
 *   <li>store it (directory or S3) and confirm it is there in full;</li>
 *   <li>record it in the register;</li>
 *   <li><b>only then</b> delete the month's entries from the table.</li>
 * </ol>
 *
 * A failure anywhere before step 4 leaves the table untouched and the claim released, so the next run starts the month again; a
 * crash between steps 4 and 5 is finished by the next run (the register says the file exists and the rows are still there).
 * Without a backup configured the month is deleted after its row count and a hash of its entries have been recorded.
 */
public final class AuditArchiver {

    private static final Logger log = LoggerFactory.getLogger(AuditArchiver.class);
    private static final Duration STALE_CLAIM = Duration.ofHours(2);
    private static final int PAGE = 500;

    public enum Outcome { ARCHIVED, DELETED_WITHOUT_BACKUP, RESUMED_REMOVAL, NOTHING_TO_DO }

    /** The parts that exist only when entries are archived to a file. */
    public record Destination(AuditSigner signer, PublicKey encryptionKey, String encryptionKeyId, AuditArchiveSink sink,
                              PublicKey signingPublicKey, Path workDir, int chunkSize) {}

    private final AuditEventStore store;
    private final ArchiveRegister register;
    private final Destination destination;   // null: delete without a backup
    private final AuthEventPublisher events;

    public AuditArchiver(AuditEventStore store, ArchiveRegister register, Destination destination, AuthEventPublisher events) {
        this.store = store;
        this.register = register;
        this.destination = destination;
        this.events = events;
    }

    public Outcome archive(YearMonth month) {
        String key = month.toString();
        Instant from = month.atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();
        Instant to = month.plusMonths(1).atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();

        Optional<ArchiveRegister.Entry> existing = register.find(key);
        if (existing.isPresent() && existing.get().status() != ArchiveRegister.Status.IN_PROGRESS) {
            ArchiveRegister.Entry done = existing.get();
            return done.rowsRemoved() ? Outcome.NOTHING_TO_DO : finishRemoval(done, from, to);
        }
        if (!register.claim(key, STALE_CLAIM)) return Outcome.NOTHING_TO_DO;   // another instance has it

        try {
            long count = count(from, to);
            if (count == 0) {
                register.release(key);
                return Outcome.NOTHING_TO_DO;
            }
            Outcome outcome = destination == null ? deleteWithoutBackup(key, from, to, count) : archiveToFile(month, key, from, to, count);
            return outcome;
        } catch (RuntimeException e) {
            register.release(key);
            publish(false, Map.of("month", key, "mode", destination == null ? "none" : destination.sink().kind(),
                    "error", String.valueOf(e.getMessage())));
            throw e;
        }
    }

    // ── with a file ─────────────────────────────────────────────────────────────

    private Outcome archiveToFile(YearMonth month, String key, Instant from, Instant to, long count) {
        Optional<ArchiveRegister.Entry> previous = register.latestArchivedBefore(key);
        String name = "audit-" + key + ".tska";
        Path work = null;
        try {
            Path base = destination.workDir() != null ? destination.workDir() : Path.of(System.getProperty("java.io.tmpdir"));
            Files.createDirectories(base);
            work = Files.createTempDirectory(base, "audit-archive-");
            Path file = work.resolve(name);
            ArchiveWriter.Result written = ArchiveWriter.write(file, key, destination.encryptionKey(), destination.encryptionKeyId(),
                    destination.chunkSize(), previous.map(ArchiveRegister.Entry::manifestSha256).orElse(null), destination.signer(),
                    sink -> stream(from, to, sink));

            if (written.manifest().rowCount() != count) {
                throw new ArchiveException("The month changed while it was being archived (" + count + " entries before, "
                        + written.manifest().rowCount() + " in the archive); nothing was deleted");
            }
            if (destination.signingPublicKey() != null) {
                ArchiveReader.Verification check = ArchiveReader.verify(file, destination.signingPublicKey(), written.fileSha256(), written.manifestSha256());
                if (!check.valid()) throw new ArchiveException("The new archive does not verify: " + String.join("; ", check.problems()));
            }
            String location = destination.sink().store(file, name);
            if (!destination.sink().exists(name, written.fileBytes())) throw new ArchiveException(name + " is not in the destination after storing it");

            ArchiveRegister.Entry entry = new ArchiveRegister.Entry(key, ArchiveRegister.Status.ARCHIVED, written.manifest().rowCount(),
                    parse(written.manifest().firstOccurredAt()), parse(written.manifest().lastOccurredAt()), name, location,
                    written.fileSha256(), written.manifestSha256(), Base64.getEncoder().encodeToString(written.signature()),
                    written.manifest().signingKeyId(), written.manifest().encryptionKeyId(),
                    previous.map(ArchiveRegister.Entry::month).orElse(null), written.manifest().previousManifestSha256(), false, null, null);
            register.complete(entry);

            long removed = store.purgeRange(from, to);
            register.markRowsRemoved(key);
            log.info("[tsk-auth/audit] Archived {} ({} entries) to {} and removed them from the table ({} rows).", key, count, location, removed);
            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("month", key);
            meta.put("mode", destination.sink().kind());
            meta.put("rows", String.valueOf(count));
            meta.put("location", location);
            meta.put("fileSha256", written.fileSha256());
            meta.put("manifestSha256", written.manifestSha256());
            publish(true, meta);
            return Outcome.ARCHIVED;
        } catch (IOException e) {
            throw new ArchiveException("Could not archive " + key + ": " + e.getMessage(), e);
        } finally {
            deleteQuietly(work);
        }
    }

    // ── without a file ──────────────────────────────────────────────────────────

    private Outcome deleteWithoutBackup(String key, Instant from, Instant to, long count) {
        MessageDigest digest = sha256();
        long[] rows = {0};
        Instant[] newest = {null};
        Instant[] oldest = {null};
        stream(from, to, entry -> {
            digest.update((AuditRows.json(entry) + "\n").getBytes(StandardCharsets.UTF_8));
            rows[0]++;
            if (newest[0] == null) newest[0] = entry.occurredAt();
            oldest[0] = entry.occurredAt();
        });
        if (rows[0] != count) throw new ArchiveException("The month changed while it was being read; nothing was deleted");

        register.complete(new ArchiveRegister.Entry(key, ArchiveRegister.Status.DELETED_WITHOUT_BACKUP, rows[0], newest[0], oldest[0],
                null, null, HexFormat.of().formatHex(digest.digest()), null, null, null, null, null, null, false, null, null));
        long removed = store.purgeRange(from, to);
        register.markRowsRemoved(key);
        log.warn("[tsk-auth/audit] Deleted {} ({} entries) WITHOUT a backup (retention.archive.mode=none); {} rows removed.", key, count, removed);
        publish(true, Map.of("month", key, "mode", "none", "rows", String.valueOf(count), "backup", "none"));
        return Outcome.DELETED_WITHOUT_BACKUP;
    }

    // ── finishing what a crash interrupted ──────────────────────────────────────

    private Outcome finishRemoval(ArchiveRegister.Entry done, Instant from, Instant to) {
        long remaining = count(from, to);
        if (remaining > done.rowCount()) {
            throw new ArchiveException("The register says " + done.month() + " held " + done.rowCount() + " entries but the table has "
                    + remaining + "; nothing was deleted");
        }
        long removed = remaining == 0 ? 0 : store.purgeRange(from, to);
        register.markRowsRemoved(done.month());
        log.info("[tsk-auth/audit] Finished removing {} from the table ({} rows) after an interrupted run.", done.month(), removed);
        return Outcome.RESUMED_REMOVAL;
    }

    // ── helpers ─────────────────────────────────────────────────────────────────

    private long count(Instant from, Instant to) {
        return store.find(new AuditQuery(null, null, from, to, 0, 1)).total();
    }

    /** All entries of the window, newest first, page by page. */
    private void stream(Instant from, Instant to, Consumer<AuditEntry> sink) {
        AuditQuery q = new AuditQuery(null, null, from, to, 0, 1);
        Instant afterTime = null;
        String afterId = null;
        while (true) {
            List<AuditEntry> page = store.findAfter(q, afterTime, afterId, PAGE);
            if (page.isEmpty()) return;
            page.forEach(sink);
            AuditEntry last = page.get(page.size() - 1);
            afterTime = last.occurredAt();
            afterId = last.id();
        }
    }

    private void publish(boolean success, Map<String, String> metadata) {
        try {
            events.publish(AuthEvent.of(EventType.AUDIT_ARCHIVED, null, "SYSTEM", null, null, success, metadata));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/audit] Could not publish the archive event: {}", e.toString());
        }
    }

    private static Instant parse(String instant) {
        return instant == null ? null : Instant.parse(instant);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new ArchiveException("SHA-256 is not available", e);
        }
    }

    private static void deleteQuietly(Path directory) {
        if (directory == null) return;
        try (var files = Files.walk(directory)) {
            files.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // a leftover temp folder is not worth failing a finished archive for
        }
    }
}
