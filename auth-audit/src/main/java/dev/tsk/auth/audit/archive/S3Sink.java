package dev.tsk.auth.audit.archive;

import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ChecksumAlgorithm;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Keeps archives in an S3 bucket. With {@code objectLockDays > 0} each object is written under S3 Object Lock in compliance
 * mode, so that nobody, the account root included, can change or delete it until the period ends: the strongest protection
 * against a file on cold storage being replaced. (The bucket must have been created with Object Lock enabled.) The upload carries a
 * SHA-256 checksum that S3 verifies, and the object is read back (HEAD) to confirm its size.
 */
public final class S3Sink implements AuditArchiveSink {

    private final S3Client s3;
    private final String bucket;
    private final String prefix;
    private final int objectLockDays;
    private final String storageClass;

    public S3Sink(S3Client s3, String bucket, String prefix, int objectLockDays, String storageClass) {
        this.s3 = s3;
        this.bucket = bucket;
        this.prefix = prefix == null ? "" : prefix;
        this.objectLockDays = objectLockDays;
        this.storageClass = storageClass;
    }

    @Override public String kind() { return "s3"; }

    @Override
    public String store(Path file, String name) {
        String key = prefix + name;
        try {
            PutObjectRequest.Builder request = PutObjectRequest.builder().bucket(bucket).key(key)
                    .contentType("application/octet-stream").checksumAlgorithm(ChecksumAlgorithm.SHA256);
            if (storageClass != null && !storageClass.isBlank()) request.storageClass(storageClass.trim());
            if (objectLockDays > 0) {
                request.objectLockMode(ObjectLockMode.COMPLIANCE).objectLockRetainUntilDate(Instant.now().plus(objectLockDays, ChronoUnit.DAYS));
            }
            s3.putObject(request.build(), RequestBody.fromFile(file));
            if (!exists(name, Files.size(file))) throw new ArchiveException("S3 does not show " + key + " with the size that was uploaded");
            return "s3://" + bucket + "/" + key;
        } catch (S3Exception e) {
            throw new ArchiveException("Could not upload " + key + " to S3: " + e.getMessage(), e);
        } catch (java.io.IOException e) {
            throw new ArchiveException("Could not read " + file + ": " + e.getMessage(), e);
        }
    }

    @Override
    public boolean exists(String name, long size) {
        try {
            HeadObjectResponse head = s3.headObject(HeadObjectRequest.builder().bucket(bucket).key(prefix + name).build());
            return head.contentLength() != null && head.contentLength() == size;
        } catch (NoSuchKeyException e) {
            return false;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) return false;
            throw new ArchiveException("Could not look for " + prefix + name + " in S3: " + e.getMessage(), e);
        }
    }
}
