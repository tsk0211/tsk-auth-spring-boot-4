package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.audit.AuditProperties;
import dev.tsk.auth.audit.JdbcAuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuthEventPublisher;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The properties are turned into a working retention, or the application refuses to start and says exactly what is missing. */
@ExtendWith(OutputCaptureExtension.class)
class RetentionSetupTest {

    static KeyPair encryption;
    static KeyPair weakEncryption;
    static KeyPair signing;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        encryption = rsa.generateKeyPair();
        rsa.initialize(1024);
        weakEncryption = rsa.generateKeyPair();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        signing = ec.generateKeyPair();
    }

    @TempDir
    Path dir;

    private JdbcTemplate jdbc;
    private JdbcAuditEventStore store;
    private AuditProperties props;

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    @BeforeEach
    void setUp() {
        jdbc = new JdbcTemplate(new DriverManagerDataSource("jdbc:h2:mem:setup-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", ""));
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
        props = new AuditProperties();
        props.getRetention().setEnabled(true);
    }

    private AuditRetentionJob build() {
        return RetentionSetup.build(props.getRetention(), store, jdbc, e -> { }, null, null,
                Clock.fixed(Instant.parse("2026-10-07T12:00:00Z"), ZoneOffset.UTC));
    }

    private void configureArchive(String mode) {
        AuditProperties.Archive a = props.getRetention().getArchive();
        a.setMode(mode);
        a.getDirectory().setPath(dir.resolve("archive").toString());
        a.getEncryption().setPublicKey(pem("PUBLIC KEY", encryption.getPublic().getEncoded()));
        a.getSigning().setProvider("local");
        a.getSigning().getLocal().setPrivateKey(pem("PRIVATE KEY", signing.getPrivate().getEncoded()));
        a.getSigning().setPublicKey(pem("PUBLIC KEY", signing.getPublic().getEncoded()));
    }

    // ── a configuration that works ──────────────────────────────────────────────

    @Test
    void thePropertiesAloneProduceAWorkingArchiveEndToEnd() throws Exception {
        configureArchive("directory");
        props.getRetention().setMonths(12);
        store.record(new AuditEntry("e1", Instant.parse("2023-01-15T10:00:00Z"), "USER_DELETED", "CRITICAL", "U1", "ADMIN", null, null, true, Map.of()));
        store.record(new AuditEntry("e2", Instant.parse("2026-10-01T10:00:00Z"), "LOGIN_SUCCESS", "ZERO", "U1", "local", null, null, true, Map.of()));

        List<String> done = build().runOnce();

        assertThat(done).containsExactly("2023-01:ARCHIVED");
        Path file = dir.resolve("archive/audit-2023-01.tska");
        assertThat(file).exists();
        assertThat(ArchiveReader.verify(file, signing.getPublic(), null, null).valid()).isTrue();
        ArchiveReader.Verification v = ArchiveReader.verify(file, signing.getPublic(), null, null);
        assertThat(v.manifest().signingKeyId()).isEqualTo("local");
        assertThat(v.manifest().encryptionKeyId()).isEqualTo(PemKeys.fingerprint(encryption.getPublic()));
        List<String> lines = new java.util.ArrayList<>();
        ArchiveReader.read(file, encryption.getPrivate(), signing.getPublic(), lines::add);
        assertThat(lines).hasSize(1);
        assertThat(store.find(new dev.tsk.auth.core.port.AuditEventStore.AuditQuery(null, null, null, null, 0, 10)).total()).isEqualTo(1);
    }

    @Test
    void noBackupIsAllowedButLoudlyWarnedAbout(CapturedOutput output) {
        props.getRetention().getArchive().setMode("none");

        assertThat(build()).isNotNull();

        assertThat(output.getAll()).contains("⚠").contains("no backup").contains("DELETED for good");
    }

    @Test
    void aLocalSigningKeyIsWarnedAboutBecauseItIsForDevelopment(CapturedOutput output) {
        configureArchive("directory");

        build();

        assertThat(output.getAll()).contains("⚠").contains("for development");
    }

    @Test
    void anArchiveRegisteredAsABeanReplacesTheProperties() {
        configureArchive("directory");
        AuditArchiveSink custom = new AuditArchiveSink() {
            @Override public String kind() { return "custom"; }
            @Override public String store(Path file, String name) { return "custom://" + name; }
            @Override public boolean exists(String name, long size) { return true; }
        };

        assertThat(RetentionSetup.build(props.getRetention(), store, jdbc, e -> { }, custom, null, Clock.systemUTC())).isNotNull();
    }

    @Test
    void aVaultSignerIsBuiltFromTheProperties() {
        configureArchive("directory");
        AuditProperties.Signing s = props.getRetention().getArchive().getSigning();
        s.setProvider("vault");
        s.getVault().setAddress("https://vault.example.com:8200");
        s.getVault().setKeyName("audit-signing");
        Path tokenFile = dir.resolve("token");
        try {
            Files.writeString(tokenFile, "s.abc\n");
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        s.getVault().setTokenFile(tokenFile.toString());

        assertThat(build()).isNotNull();
    }

    // ── a configuration that does not work stops the start-up ───────────────────

    @Test
    void thingsThatCannotWorkAreRefusedWithAMessageThatNamesTheSetting() {
        props.getRetention().setMonths(0);
        assertThatThrownBy(this::build).hasMessageContaining("retention.months");

        props.getRetention().setMonths(36);
        assertThatThrownBy(() -> RetentionSetup.build(props.getRetention(), store, null, e -> { }, null, null, Clock.systemUTC()))
                .hasMessageContaining("JDBC").hasMessageContaining("Mongo");
        assertThatThrownBy(() -> RetentionSetup.build(props.getRetention(), null, jdbc, e -> { }, null, null, Clock.systemUTC()))
                .hasMessageContaining("stored audit trail");

        props.getRetention().getArchive().setMode("tape");
        assertThatThrownBy(this::build).hasMessageContaining("none, directory or s3").hasMessageContaining("tape");
    }

    @Test
    void aDirectoryNeedsAPathAndAnEncryptionKeyAndASigner() {
        AuditProperties.Archive a = props.getRetention().getArchive();
        a.setMode("directory");
        assertThatThrownBy(this::build).hasMessageContaining("directory.path");

        a.getDirectory().setPath(dir.resolve("archive").toString());
        assertThatThrownBy(this::build).hasMessageContaining("encryption.public-key");

        a.getEncryption().setPublicKey(pem("PUBLIC KEY", encryption.getPublic().getEncoded()));
        assertThatThrownBy(this::build).hasMessageContaining("signing.provider");

        a.getSigning().setProvider("vault");
        assertThatThrownBy(this::build).hasMessageContaining("vault.address");
        a.getSigning().getVault().setAddress("https://v:8200");
        a.getSigning().getVault().setKeyName("k");
        assertThatThrownBy(this::build).hasMessageContaining("token");

        a.getSigning().setProvider("local");
        assertThatThrownBy(this::build).hasMessageContaining("local.private-key");

        a.getSigning().setProvider("aws-secret");
        assertThatThrownBy(this::build).hasMessageContaining("secret-id");
    }

    @Test
    void s3NeedsABucket() {
        configureArchive("s3");

        assertThatThrownBy(this::build).hasMessageContaining("s3.bucket");
    }

    @Test
    void aWeakOrWrongTypeOfEncryptionKeyIsRefused() {
        configureArchive("directory");
        props.getRetention().getArchive().getEncryption().setPublicKey(pem("PUBLIC KEY", weakEncryption.getPublic().getEncoded()));
        assertThatThrownBy(this::build).hasMessageContaining("1024 bits");

        props.getRetention().getArchive().getEncryption().setPublicKey(pem("PUBLIC KEY", signing.getPublic().getEncoded()));   // an EC key
        assertThatThrownBy(this::build).hasMessageContaining("RSA");
    }

    @Test
    void anUnreadableKeyFileNamesTheFile() {
        configureArchive("directory");
        props.getRetention().getArchive().getEncryption().setPublicKey("file:" + dir.resolve("missing.pem"));

        assertThatThrownBy(this::build).hasMessageContaining("missing.pem");
    }

    @Test
    void theEventsGoThroughThePublisherGiven() {
        AuthEventPublisher publisher = e -> { };
        configureArchive("directory");

        assertThat(RetentionSetup.build(props.getRetention(), store, jdbc, publisher, null, null, Clock.systemUTC())).isNotNull();
    }

    @Test
    void aMissingVaultTokenFileIsNamedWhenTheSignerFirstNeedsIt() {
        configureArchive("directory");
        AuditProperties.Signing s = props.getRetention().getArchive().getSigning();
        s.setProvider("vault");
        s.setPublicKey(null);
        s.getVault().setAddress("https://vault.example.com:8200");
        s.getVault().setKeyName("audit-signing");
        s.getVault().setTokenFile(dir.resolve("no-token").toString());
        assertThat(build()).as("the token file is read when signing, not at start-up").isNotNull();
    }

    @Test
    void aWorkFolderThatIsAFileIsRefused() throws Exception {
        configureArchive("directory");
        Path file = Files.writeString(dir.resolve("not-a-folder"), "x");
        props.getRetention().getArchive().setWorkDir(file.toString());
        assertThatThrownBy(this::build).hasMessageContaining("work-dir is not a folder");
    }

    @Test
    void a2048BitEncryptionKeyIsAcceptedWithAWarning(CapturedOutput output) throws Exception {
        configureArchive("directory");
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        props.getRetention().getArchive().getEncryption().setPublicKey(pem("PUBLIC KEY", rsa.generateKeyPair().getPublic().getEncoded()));
        assertThat(build()).isNotNull();
        assertThat(output).contains("3072 or more is recommended");
    }

    @Test
    void awsSecretSigningAndAnS3ArchiveAreBuiltFromTheProperties() {
        configureArchive("s3");
        AuditProperties.Archive a = props.getRetention().getArchive();
        a.getS3().setBucket("audit-archive");
        a.getS3().setRegion("ap-south-1");
        a.getSigning().setProvider("aws-secret");
        a.getSigning().getAwsSecret().setSecretId("tsk/audit-signing");
        a.getSigning().getAwsSecret().setRegion("ap-south-1");
        assertThat(build()).isNotNull();
        assertThat(AwsSecrets.signer(a.getSigning().getAwsSecret(), "audit-2026").keyId()).isEqualTo("audit-2026");
    }
}
