package dev.tsk.email.autoconfigure;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static java.util.Map.entry;
import static org.assertj.core.api.Assertions.assertThat;

class TskEmailPropertiesBindingTest {

    private static TskEmailProperties bind(Map<String, String> values) {
        return new Binder(new MapConfigurationPropertySource(values))
                .bindOrCreate("tsk.email", TskEmailProperties.class);
    }

    @Test
    void everySettingBindsFromConfiguration() {
        TskEmailProperties p = bind(Map.ofEntries(
                entry("tsk.email.provider", "chain"),
                entry("tsk.email.chain", "brevo:300,ses"),
                entry("tsk.email.from-address", "no-reply@x.io"),
                entry("tsk.email.from-name", "X"),
                entry("tsk.email.async", "false"),
                entry("tsk.email.threads", "4"),
                entry("tsk.email.queue-capacity", "50"),
                entry("tsk.email.accounts.brevo.host", "smtp.brevo.com"),
                entry("tsk.email.accounts.brevo.port", "2525"),
                entry("tsk.email.accounts.brevo.username", "u"),
                entry("tsk.email.accounts.brevo.password", "p"),
                entry("tsk.email.accounts.brevo.from-address", "a@x.io"),
                entry("tsk.email.accounts.brevo.from-name", "Brevo"),
                entry("tsk.email.accounts.brevo.auth", "false"),
                entry("tsk.email.templates.location", "file:/etc/mail"),
                entry("tsk.email.branding.app-name", "Acme"),
                entry("tsk.email.branding.accent-color", "#123456"),
                entry("tsk.email.branding.support-url", "https://x.io/help"),
                entry("tsk.email.identities.billing.address", "billing@x.io"),
                entry("tsk.email.identities.billing.from-name", "Billing"),
                entry("tsk.email.identities.billing.reply-to", "help@x.io"),
                entry("tsk.email.identities.billing.types", "INVOICE,RECEIPT"),
                entry("tsk.email.outbox.store", " JDBC "),
                entry("tsk.email.outbox.max-attempts", "3"),
                entry("tsk.email.outbox.initial-backoff", "10s"),
                entry("tsk.email.outbox.multiplier", "1.5"),
                entry("tsk.email.outbox.max-backoff", "5m"),
                entry("tsk.email.outbox.batch-size", "7"),
                entry("tsk.email.outbox.poll-interval", "2s"),
                entry("tsk.email.outbox.lease", "1m"),
                entry("tsk.email.outbox.retention", "3d"),
                entry("tsk.email.outbox.expiry.OTP", "10m"),
                entry("tsk.email.outbox.default-expiry", "12h"),
                entry("tsk.email.outbox.direct-send-when-store-fails", "false"),
                entry("tsk.email.outbox.encryption.key", "k1"),
                entry("tsk.email.outbox.encryption.previous-keys", "k0"),
                entry("tsk.email.alerts.to", "ops@x.io"),
                entry("tsk.email.alerts.min-interval", "1h"),
                entry("tsk.email.alerts.check-interval", "30s"),
                entry("tsk.email.alerts.backlog", "99")));

        assertThat(p.getProvider()).isEqualTo(TskEmailProperties.Provider.CHAIN);
        assertThat(p.getChain()).isEqualTo("brevo:300,ses");
        assertThat(p.getFromAddress()).isEqualTo("no-reply@x.io");
        assertThat(p.getFromName()).isEqualTo("X");
        assertThat(p.isAsync()).isFalse();
        assertThat(p.getThreads()).isEqualTo(4);
        assertThat(p.getQueueCapacity()).isEqualTo(50);

        TskEmailProperties.Account brevo = p.getAccounts().get("brevo");
        assertThat(brevo.getHost()).isEqualTo("smtp.brevo.com");
        assertThat(brevo.getPort()).isEqualTo(2525);
        assertThat(brevo.getUsername()).isEqualTo("u");
        assertThat(brevo.getPassword()).isEqualTo("p");
        assertThat(brevo.getFromAddress()).isEqualTo("a@x.io");
        assertThat(brevo.getFromName()).isEqualTo("Brevo");
        assertThat(brevo.isAuth()).isFalse();

        assertThat(p.getTemplates().getLocation()).isEqualTo("file:/etc/mail");
        assertThat(p.getBranding().getAppName()).isEqualTo("Acme");
        assertThat(p.getBranding().getAccentColor()).isEqualTo("#123456");
        assertThat(p.getBranding().getSupportUrl()).isEqualTo("https://x.io/help");

        TskEmailProperties.Identity billing = p.getIdentities().get("billing");
        assertThat(billing.getAddress()).isEqualTo("billing@x.io");
        assertThat(billing.getFromName()).isEqualTo("Billing");
        assertThat(billing.getReplyTo()).isEqualTo("help@x.io");
        assertThat(billing.getTypes()).containsExactly("INVOICE", "RECEIPT");

        TskEmailProperties.Outbox outbox = p.getOutbox();
        assertThat(outbox.getStore()).isEqualTo("jdbc");
        assertThat(outbox.getMaxAttempts()).isEqualTo(3);
        assertThat(outbox.getInitialBackoff()).isEqualTo(Duration.ofSeconds(10));
        assertThat(outbox.getMultiplier()).isEqualTo(1.5);
        assertThat(outbox.getMaxBackoff()).isEqualTo(Duration.ofMinutes(5));
        assertThat(outbox.getBatchSize()).isEqualTo(7);
        assertThat(outbox.getPollInterval()).isEqualTo(Duration.ofSeconds(2));
        assertThat(outbox.getLease()).isEqualTo(Duration.ofMinutes(1));
        assertThat(outbox.getRetention()).isEqualTo(Duration.ofDays(3));
        assertThat(outbox.getExpiry()).containsEntry("OTP", Duration.ofMinutes(10));
        assertThat(outbox.getDefaultExpiry()).isEqualTo(Duration.ofHours(12));
        assertThat(outbox.isDirectSendWhenStoreFails()).isFalse();
        assertThat(outbox.getEncryption().getKey()).isEqualTo("k1");
        assertThat(outbox.getEncryption().getPreviousKeys()).isEqualTo(List.of("k0"));

        assertThat(p.getAlerts().getTo()).isEqualTo("ops@x.io");
        assertThat(p.getAlerts().getMinInterval()).isEqualTo(Duration.ofHours(1));
        assertThat(p.getAlerts().getCheckInterval()).isEqualTo(Duration.ofSeconds(30));
        assertThat(p.getAlerts().getBacklog()).isEqualTo(99);
    }

    @Test
    void blanksFallBackToDefaultsAndTheKeyIsNeverPrinted() {
        TskEmailProperties p = new TskEmailProperties();
        p.setChain(null);
        p.getOutbox().setStore("  ");
        assertThat(p.getChain()).isEmpty();
        assertThat(p.getOutbox().getStore()).isEqualTo("auto");
        assertThat(p.getProvider()).isEqualTo(TskEmailProperties.Provider.NONE);

        TskEmailProperties.Encryption e = p.getOutbox().getEncryption();
        assertThat(e).hasToString("Encryption[key=unset]");
        e.setKey("secret-key-value");
        assertThat(e.toString()).isEqualTo("Encryption[key=set]").doesNotContain("secret");
    }
}
