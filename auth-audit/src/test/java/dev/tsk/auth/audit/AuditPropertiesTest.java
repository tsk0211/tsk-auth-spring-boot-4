package dev.tsk.auth.audit;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Every tsk.auth.audit.* setting binds under the name the docs give it, and the defaults keep the trail on. */
class AuditPropertiesTest {

    private static AuditProperties bind(Map<String, String> values) {
        return new Binder(new MapConfigurationPropertySource(values)).bindOrCreate("tsk.auth.audit", AuditProperties.class);
    }

    @Test
    void theDefaultsKeepTheTrailOnAndArchivingOff() {
        AuditProperties p = bind(Map.of());
        assertThat(p.isEnabled()).isTrue();
        assertThat(p.isLog()).isTrue();
        assertThat(p.getStore()).isEqualTo("auto");
        assertThat(p.getExclude()).containsExactly("API_KEY_USED");
        assertThat(p.getEndpoints()).isEqualTo("secured-mutating");
        assertThat(p.getExportMaxRows()).isEqualTo(100_000);
        assertThat(p.getAsync().isEnabled()).isTrue();
        assertThat(p.getRetention().isEnabled()).isFalse();
        assertThat(p.getRetention().getMonths()).isEqualTo(36);
        assertThat(p.getRetention().getArchive().getMode()).isEqualTo("none");
        assertThat(p.getRetention().getArchive().getSigning().getVault().getMount()).isEqualTo("transit");
        assertThat(p.getRetention().getArchive().getSigning().getVault().getAlgorithm()).isEqualTo("SHA256withECDSA");
        assertThat(p.getRetention().getArchive().getS3().getPrefix()).isEmpty();
    }

    @Test
    void everySettingBinds() {
        String a = "tsk.auth.audit.";
        String ar = a + "retention.archive.";
        AuditProperties p = bind(Map.ofEntries(
                Map.entry(a + "enabled", "false"), Map.entry(a + "log", "false"), Map.entry(a + "store", "jdbc"),
                Map.entry(a + "exclude", "LOGIN_SUCCESS"), Map.entry(a + "endpoints", "all"),
                Map.entry(a + "export-max-rows", "500"),
                Map.entry(a + "async.enabled", "false"), Map.entry(a + "async.queue-size", "50"),
                Map.entry(a + "async.batch-size", "5"), Map.entry(a + "async.flush-interval-ms", "10"),
                Map.entry(a + "async.shutdown-wait-ms", "20"),
                Map.entry(a + "retention.enabled", "true"), Map.entry(a + "retention.months", "12"),
                Map.entry(a + "retention.check-interval", "2h"), Map.entry(a + "retention.start-delay", "30s"),
                Map.entry(ar + "mode", "s3"), Map.entry(ar + "work-dir", "/tmp/audit"),
                Map.entry(ar + "encryption.public-key", "PUB"), Map.entry(ar + "encryption.key-id", "enc-1"),
                Map.entry(ar + "signing.provider", "vault"), Map.entry(ar + "signing.key-id", "sig-1"),
                Map.entry(ar + "signing.public-key", "SIGPUB"), Map.entry(ar + "signing.local.private-key", "PRIV"),
                Map.entry(ar + "signing.vault.address", "https://vault"), Map.entry(ar + "signing.vault.token", "t"),
                Map.entry(ar + "signing.vault.token-file", "/run/token"), Map.entry(ar + "signing.vault.namespace", "ns"),
                Map.entry(ar + "signing.vault.mount", "keys"), Map.entry(ar + "signing.vault.key-name", "audit"),
                Map.entry(ar + "signing.vault.algorithm", "SHA384withECDSA"),
                Map.entry(ar + "signing.aws-secret.secret-id", "arn:secret"), Map.entry(ar + "signing.aws-secret.region", "ap-south-1"),
                Map.entry(ar + "directory.path", "/archive"),
                Map.entry(ar + "s3.bucket", "audit-bucket"), Map.entry(ar + "s3.prefix", "trail/"),
                Map.entry(ar + "s3.region", "ap-south-1"), Map.entry(ar + "s3.object-lock-days", "365"),
                Map.entry(ar + "s3.storage-class", "GLACIER")));

        assertThat(p.isEnabled()).isFalse();
        assertThat(p.isLog()).isFalse();
        assertThat(p.getStore()).isEqualTo("jdbc");
        assertThat(p.getExclude()).containsExactly("LOGIN_SUCCESS");
        assertThat(p.getEndpoints()).isEqualTo("all");
        assertThat(p.getExportMaxRows()).isEqualTo(500);
        AuditProperties.Async async = p.getAsync();
        assertThat(async.isEnabled()).isFalse();
        assertThat(async.getQueueSize()).isEqualTo(50);
        assertThat(async.getBatchSize()).isEqualTo(5);
        assertThat(async.getFlushIntervalMs()).isEqualTo(10);
        assertThat(async.getShutdownWaitMs()).isEqualTo(20);
        AuditProperties.Retention r = p.getRetention();
        assertThat(r.isEnabled()).isTrue();
        assertThat(r.getMonths()).isEqualTo(12);
        assertThat(r.getCheckInterval()).isEqualTo(Duration.ofHours(2));
        assertThat(r.getStartDelay()).isEqualTo(Duration.ofSeconds(30));
        AuditProperties.Archive archive = r.getArchive();
        assertThat(archive.getMode()).isEqualTo("s3");
        assertThat(archive.getWorkDir()).isEqualTo("/tmp/audit");
        assertThat(archive.getEncryption().getPublicKey()).isEqualTo("PUB");
        assertThat(archive.getEncryption().getKeyId()).isEqualTo("enc-1");
        AuditProperties.Signing s = archive.getSigning();
        assertThat(s.getProvider()).isEqualTo("vault");
        assertThat(s.getKeyId()).isEqualTo("sig-1");
        assertThat(s.getPublicKey()).isEqualTo("SIGPUB");
        assertThat(s.getLocal().getPrivateKey()).isEqualTo("PRIV");
        assertThat(s.getVault().getAddress()).isEqualTo("https://vault");
        assertThat(s.getVault().getToken()).isEqualTo("t");
        assertThat(s.getVault().getTokenFile()).isEqualTo("/run/token");
        assertThat(s.getVault().getNamespace()).isEqualTo("ns");
        assertThat(s.getVault().getMount()).isEqualTo("keys");
        assertThat(s.getVault().getKeyName()).isEqualTo("audit");
        assertThat(s.getVault().getAlgorithm()).isEqualTo("SHA384withECDSA");
        assertThat(s.getAwsSecret().getSecretId()).isEqualTo("arn:secret");
        assertThat(s.getAwsSecret().getRegion()).isEqualTo("ap-south-1");
        assertThat(archive.getDirectory().getPath()).isEqualTo("/archive");
        assertThat(archive.getS3().getBucket()).isEqualTo("audit-bucket");
        assertThat(archive.getS3().getPrefix()).isEqualTo("trail/");
        assertThat(archive.getS3().getRegion()).isEqualTo("ap-south-1");
        assertThat(archive.getS3().getObjectLockDays()).isEqualTo(365);
        assertThat(archive.getS3().getStorageClass()).isEqualTo("GLACIER");
    }
}
