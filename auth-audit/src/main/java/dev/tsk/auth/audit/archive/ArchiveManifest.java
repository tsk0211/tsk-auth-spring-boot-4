package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * What a monthly archive says about itself. The signature covers the exact bytes of this object as written in the file, so a
 * changed row count, hash or month is caught even though the manifest is readable without any decryption key.
 *
 * @param month                   {@code YYYY-MM}, in UTC
 * @param rowCount                entries in the archive
 * @param firstOccurredAt         the newest entry (the file lists newest first)
 * @param lastOccurredAt          the oldest entry
 * @param plaintextSha256         SHA-256 of the entries as they were written (one JSON object per line), before compression
 * @param bodySha256              SHA-256 of every byte of the file before this manifest (header and encrypted chunks)
 * @param previousManifestSha256  SHA-256 of the previous month's manifest, so a missing or replaced month breaks the chain; null for the first
 * @param signingKeyId            which key signed it
 * @param encryptionKeyId         which public key the data key was wrapped for
 * @param signatureAlgorithm      {@code SHA256withECDSA} or {@code SHA256withRSA}
 * @param createdAt               when the archive was made
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ArchiveManifest(int formatVersion, String month, long rowCount, String firstOccurredAt, String lastOccurredAt,
                              String plaintextSha256, String bodySha256, String previousManifestSha256, String signingKeyId,
                              String encryptionKeyId, String signatureAlgorithm, String createdAt) {}
