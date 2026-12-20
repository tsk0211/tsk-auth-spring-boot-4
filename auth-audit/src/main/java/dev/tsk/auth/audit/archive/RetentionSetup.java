package dev.tsk.auth.audit.archive;

import dev.tsk.auth.audit.AuditProperties;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuthEventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.util.ClassUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Clock;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * Builds the retention job from the {@code tsk.auth.audit.retention.*} properties, and refuses to start when they do not add up:
 * a retention that is switched on but cannot archive must stop the application at start-up, not discover it a month later.
 * (An archive destination or signer registered as a bean wins over the properties.)
 */
public final class RetentionSetup {

    private static final Logger log = LoggerFactory.getLogger(RetentionSetup.class);

    private RetentionSetup() {}

    public static AuditRetentionJob build(AuditProperties.Retention retention, AuditEventStore store, JdbcTemplate jdbc,
                                          AuthEventPublisher events, AuditArchiveSink customSink, AuditSigner customSigner, Clock clock) {
        if (retention.getMonths() < 1) fail("tsk.auth.audit.retention.months must be at least 1, not " + retention.getMonths());
        if (store == null) fail("Retention needs a stored audit trail, but tsk.auth.audit.store is none or there is no store");
        if (jdbc == null) {
            fail("Retention keeps its register in the database, so it needs a JDBC datasource (JPA adapter). The Mongo store is not supported "
                    + "by retention yet: switch tsk.auth.audit.retention.enabled off, or run the audit trail on a JDBC datasource");
        }
        AuditProperties.Archive archive = retention.getArchive();
        String mode = archive.getMode() == null ? "none" : archive.getMode().trim().toLowerCase(Locale.ROOT);
        ArchiveRegister register = new JdbcArchiveRegister(jdbc);

        AuditArchiver.Destination destination = null;
        if (customSink == null && mode.equals("none")) {
            log.warn("[tsk-auth/audit] ⚠ Audit retention is ON with no backup (retention.archive.mode=none): every month older than {} months "
                    + "is DELETED for good. Set retention.archive.mode=directory or s3 to keep it as an encrypted, signed archive file.", retention.getMonths());
        } else {
            destination = destination(archive, mode, customSink, customSigner);
        }
        AuditArchiver archiver = new AuditArchiver(store, register, destination, events);
        log.info("[tsk-auth/audit] Retention is ON: the last {} months stay in the database, older months go to {} (checked every {}).",
                retention.getMonths(), destination == null ? "nowhere (deleted)" : destination.sink().kind(), retention.getCheckInterval());
        return new AuditRetentionJob(store, archiver, retention.getMonths(), retention.getStartDelay(), retention.getCheckInterval(), clock);
    }

    private static AuditArchiver.Destination destination(AuditProperties.Archive archive, String mode, AuditArchiveSink customSink, AuditSigner customSigner) {
        AuditArchiveSink sink = customSink != null ? customSink : switch (mode) {
            case "directory" -> {
                String path = archive.getDirectory().getPath();
                if (path == null || path.isBlank()) fail("tsk.auth.audit.retention.archive.directory.path is required for archive.mode=directory");
                yield new DirectorySink(Path.of(path));
            }
            case "s3" -> s3(archive.getS3());
            default -> fail("tsk.auth.audit.retention.archive.mode must be none, directory or s3, not '" + mode + "'");
        };

        // encryption: the public key the archives are readable with
        if (archive.getEncryption().getPublicKey() == null || archive.getEncryption().getPublicKey().isBlank()) {
            fail("tsk.auth.audit.retention.archive.encryption.public-key is required: archives are encrypted for it, and the matching private "
                    + "key (kept by whoever may read old archives, not by this application) opens them");
        }
        PublicKey encryption = PemKeys.publicKey(PemKeys.read(archive.getEncryption().getPublicKey()));
        if (!"RSA".equals(encryption.getAlgorithm())) fail("The archive encryption key must be an RSA public key (3072 bits or more)");
        int bits = ((java.security.interfaces.RSAPublicKey) encryption).getModulus().bitLength();
        if (bits < 2048) fail("The archive encryption key is only " + bits + " bits; use RSA 3072 or more");
        if (bits < 3072) log.warn("[tsk-auth/audit] The archive encryption key is {} bits; 3072 or more is recommended.", bits);
        String encryptionKeyId = blank(archive.getEncryption().getKeyId()) ? PemKeys.fingerprint(encryption) : archive.getEncryption().getKeyId();

        // signing: the private key stays in a vault
        PublicKey signingPublic = blank(archive.getSigning().getPublicKey()) ? null : PemKeys.publicKey(PemKeys.read(archive.getSigning().getPublicKey()));
        AuditSigner signer = customSigner != null ? customSigner : signer(archive.getSigning());
        if (signingPublic == null) {
            log.warn("[tsk-auth/audit] retention.archive.signing.public-key is not set, so a new archive is not checked against the public key "
                    + "right after signing. Setting it catches a wrong key or a misconfigured vault on the first month, not at an audit.");
        }
        Path work = blank(archive.getWorkDir()) ? null : Path.of(archive.getWorkDir());
        if (work != null && Files.exists(work) && !Files.isDirectory(work)) fail("tsk.auth.audit.retention.archive.work-dir is not a folder: " + work);
        return new AuditArchiver.Destination(signer, encryption, encryptionKeyId, sink, signingPublic, work, ArchiveFormat.DEFAULT_CHUNK_SIZE);
    }

    private static AuditSigner signer(AuditProperties.Signing signing) {
        String provider = signing.getProvider() == null ? "" : signing.getProvider().trim().toLowerCase(Locale.ROOT);
        switch (provider) {
            case "vault": {
                AuditProperties.Vault v = signing.getVault();
                if (blank(v.getAddress()) || blank(v.getKeyName())) fail("signing.vault.address and signing.vault.key-name are required for signing.provider=vault");
                if (blank(v.getToken()) && blank(v.getTokenFile())) fail("signing.vault.token or signing.vault.token-file is required for signing.provider=vault");
                Supplier<String> token = blank(v.getTokenFile()) ? v::getToken : () -> {
                    try {
                        return Files.readString(Path.of(v.getTokenFile())).trim();
                    } catch (java.io.IOException e) {
                        throw new ArchiveException("Cannot read the Vault token file " + v.getTokenFile() + ": " + e.getMessage(), e);
                    }
                };
                String keyId = blank(signing.getKeyId()) ? "vault:" + v.getMount() + "/" + v.getKeyName() : signing.getKeyId();
                return new VaultTransitSigner(v.getAddress(), v.getMount(), v.getKeyName(), v.getAlgorithm(), keyId, v.getNamespace(), token, null);
            }
            case "aws-secret": {
                AuditProperties.AwsSecret a = signing.getAwsSecret();
                if (blank(a.getSecretId())) fail("signing.aws-secret.secret-id is required for signing.provider=aws-secret");
                if (!ClassUtils.isPresent("software.amazon.awssdk.services.secretsmanager.SecretsManagerClient", null)) {
                    fail("signing.provider=aws-secret needs software.amazon.awssdk:secretsmanager on the classpath");
                }
                return AwsSecrets.signer(a, blank(signing.getKeyId()) ? "aws-secret:" + a.getSecretId() : signing.getKeyId());
            }
            case "local": {
                if (blank(signing.getLocal().getPrivateKey())) fail("signing.local.private-key is required for signing.provider=local");
                log.warn("[tsk-auth/audit] ⚠ Archives are signed with a key from {} (signing.provider=local). That is for development: a key "
                        + "next to the application protects nothing. Use signing.provider=vault.", "a local file or setting");
                return new LocalKeySigner(PemKeys.privateKey(PemKeys.read(signing.getLocal().getPrivateKey())),
                        blank(signing.getKeyId()) ? "local" : signing.getKeyId());
            }
            default:
                return fail("tsk.auth.audit.retention.archive.signing.provider must be vault, aws-secret or local (or register an AuditSigner bean), not '" + provider + "'");
        }
    }

    private static AuditArchiveSink s3(AuditProperties.S3 s3) {
        if (blank(s3.getBucket())) fail("tsk.auth.audit.retention.archive.s3.bucket is required for archive.mode=s3");
        if (!ClassUtils.isPresent("software.amazon.awssdk.services.s3.S3Client", null)) {
            fail("archive.mode=s3 needs software.amazon.awssdk:s3 on the classpath");
        }
        return AwsSecrets.s3Sink(s3);
    }

    private static boolean blank(String v) {
        return v == null || v.isBlank();
    }

    private static <T> T fail(String message) {
        throw new IllegalStateException("[tsk-auth] " + message);
    }
}
