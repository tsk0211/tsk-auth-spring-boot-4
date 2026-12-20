package dev.tsk.auth.audit.archive;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The record of every month that has left the audit table: which file holds it, how many entries it had, and the hashes and
 * signature an archive is checked against. The register stays in the database after the entries are gone, so an archive file on
 * cold storage can be proven unchanged long afterwards without trusting the file itself.
 *
 * <p>It also keeps two instances of an application from archiving the same month at once: a month is claimed before work starts.
 */
public interface ArchiveRegister {

    enum Status {
        /** Claimed by an instance that is working on it (a claim that is not renewed goes stale and can be taken over). */
        IN_PROGRESS,
        /** An archive file was written, stored and confirmed. */
        ARCHIVED,
        /** Deleted on purpose with no backup ({@code archive.mode=none}); only the count and a hash of the entries remain. */
        DELETED_WITHOUT_BACKUP
    }

    /**
     * @param fileSha256   of the archive file; for {@code DELETED_WITHOUT_BACKUP}, of the deleted entries
     * @param signature    base64, over the manifest
     * @param rowsRemoved  whether the month's entries have been deleted from the table yet
     */
    record Entry(String month, Status status, long rowCount, Instant firstOccurredAt, Instant lastOccurredAt, String fileName,
                 String location, String fileSha256, String manifestSha256, String signature, String signingKeyId,
                 String encryptionKeyId, String previousMonth, String previousManifestSha256, boolean rowsRemoved,
                 Instant createdAt, Instant updatedAt) {}

    /** Takes the month for this caller: true for a new claim, or for taking over a claim not touched for {@code staleAfter}. */
    boolean claim(String month, Duration staleAfter);

    Optional<Entry> find(String month);

    /** Records the finished archive (or the deliberate deletion); {@code rowsRemoved} is false until {@link #markRowsRemoved}. */
    void complete(Entry entry);

    void markRowsRemoved(String month);

    /** Gives up a claim after a failure so that the next run starts again. */
    void release(String month);

    /** The most recent month before {@code month} that was archived with a file (the previous link of the chain). */
    Optional<Entry> latestArchivedBefore(String month);

    /** Every month, oldest first. */
    List<Entry> list();
}
