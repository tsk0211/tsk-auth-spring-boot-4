package dev.tsk.auth.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.audit.archive.AuditRetentionJob;
import dev.tsk.auth.core.port.AuditEventStore;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Retention is off by default and says so; switched on it is wired from the properties, or it stops the start-up. */
@ExtendWith(OutputCaptureExtension.class)
class AuditRetentionConfigTest {

    static KeyPair encryption;
    static KeyPair signing;

    @TempDir
    Path dir;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        encryption = rsa.generateKeyPair();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        signing = ec.generateKeyPair();
    }

    private ApplicationContextRunner runner() {
        JdbcTemplate jdbc = new JdbcTemplate(new DriverManagerDataSource("jdbc:h2:mem:cfg-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", ""));
        return new ApplicationContextRunner()
                .withBean(JdbcTemplate.class, () -> jdbc)
                .withBean(ObjectMapper.class, ObjectMapper::new)
                .withConfiguration(AutoConfigurations.of(AuditAutoConfiguration.class));
    }

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    private String[] workingRetention() throws Exception {
        Path enc = Files.writeString(dir.resolve("enc.pub"), pem("PUBLIC KEY", encryption.getPublic().getEncoded()));
        Path sign = Files.writeString(dir.resolve("sign.key"), pem("PRIVATE KEY", signing.getPrivate().getEncoded()));
        Path signPub = Files.writeString(dir.resolve("sign.pub"), pem("PUBLIC KEY", signing.getPublic().getEncoded()));
        return new String[] {
                "tsk.auth.audit.retention.enabled=true",
                "tsk.auth.audit.retention.start-delay=1h",
                "tsk.auth.audit.retention.archive.mode=directory",
                "tsk.auth.audit.retention.archive.directory.path=" + dir.resolve("archive"),
                "tsk.auth.audit.retention.archive.encryption.public-key=file:" + enc,
                "tsk.auth.audit.retention.archive.signing.provider=local",
                "tsk.auth.audit.retention.archive.signing.local.private-key=file:" + sign,
                "tsk.auth.audit.retention.archive.signing.public-key=file:" + signPub};
    }

    @Test
    void retentionIsOffByDefaultAndStartUpSaysSo(CapturedOutput output) {
        runner().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(AuditRetentionJob.class);
        });

        assertThat(output.getAll()).contains("⚠").contains("Audit retention is OFF").contains("tsk.auth.audit.retention.enabled=true");
    }

    @Test
    void noWarningWhenThereIsNoStoredTrailToTrim(CapturedOutput output) {
        runner().withPropertyValues("tsk.auth.audit.store=none").run(ctx -> assertThat(ctx).hasNotFailed());

        assertThat(output.getAll()).doesNotContain("Audit retention is OFF");
    }

    @Test
    void noWarningAndNoJobWhenTheWholeAuditTrailIsOff(CapturedOutput output) {
        runner().withPropertyValues("tsk.auth.audit.enabled=false", "tsk.auth.audit.retention.enabled=true").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(AuditRetentionJob.class);
        });

        assertThat(output.getAll()).doesNotContain("Audit retention is OFF");
    }

    @Test
    void switchedOnAndConfiguredTheJobIsWiredAndStarted(CapturedOutput output) throws Exception {
        runner().withPropertyValues(workingRetention()).withPropertyValues("tsk.auth.audit.retention.months=24").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(AuditRetentionJob.class);
            assertThat(ctx.getBean(AuditEventStore.class)).isNotNull();
            assertThat(ctx.getBean(AuditRetentionJob.class).oldestMonthKept()).isEqualTo(java.time.YearMonth.now(java.time.ZoneOffset.UTC).minusMonths(24));
        });

        assertThat(output.getAll()).contains("Retention is ON").contains("the last 24 months").doesNotContain("Audit retention is OFF");
    }

    @Test
    void switchedOnButMisconfiguredTheApplicationDoesNotStart() {
        runner().withPropertyValues("tsk.auth.audit.retention.enabled=true", "tsk.auth.audit.retention.archive.mode=directory").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).hasRootCauseMessage("[tsk-auth] tsk.auth.audit.retention.archive.directory.path is required for archive.mode=directory");
        });
    }

    @Test
    void switchedOnWithNoBackupStartsAndWarns(CapturedOutput output) {
        runner().withPropertyValues("tsk.auth.audit.retention.enabled=true", "tsk.auth.audit.retention.start-delay=1h").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(AuditRetentionJob.class);
        });

        assertThat(output.getAll()).contains("DELETED for good");
    }
}
