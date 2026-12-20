package dev.tsk.auth.audit.archive;

import dev.tsk.auth.audit.AuditProperties;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;

/**
 * The only place that builds AWS clients, so the AWS classes are loaded only when an AWS destination or key is configured. The
 * clients use the default credential chain (an instance or task role, environment, profile): no key is configured here.
 */
final class AwsSecrets {

    private AwsSecrets() {}

    static AuditSigner signer(AuditProperties.AwsSecret config, String keyId) {
        var builder = SecretsManagerClient.builder();
        if (config.getRegion() != null && !config.getRegion().isBlank()) builder.region(Region.of(config.getRegion().trim()));
        return new AwsSecretSigner(builder.build(), config.getSecretId(), keyId);
    }

    static AuditArchiveSink s3Sink(AuditProperties.S3 config) {
        var builder = S3Client.builder();
        if (config.getRegion() != null && !config.getRegion().isBlank()) builder.region(Region.of(config.getRegion().trim()));
        return new S3Sink(builder.build(), config.getBucket(), config.getPrefix(), config.getObjectLockDays(), config.getStorageClass());
    }
}
