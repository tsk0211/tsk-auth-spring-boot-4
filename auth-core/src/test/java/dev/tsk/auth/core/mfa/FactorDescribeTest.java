package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** What the factor list shows: never a secret, and optional fields only when set. */
class FactorDescribeTest {

    @Test
    void aFactorIsDescribedWithoutItsSecret() {
        Factor named = new Factor();
        named.setId("FA1");
        named.setType("TOTP");
        named.setStatus(FactorStatus.ACTIVE);
        named.setLabel("Phone");
        named.setCreatedAt(Instant.EPOCH);
        named.setLastUsedAt(Instant.EPOCH.plusSeconds(60));
        named.data("seed", "never shown");
        Factor plain = new Factor();
        plain.setId("FA2");
        plain.setType("EMAIL");

        var described = FactorService.describe(List.of(named, plain));

        assertThat(described.get(0)).containsOnlyKeys("id", "type", "status", "label", "createdAt", "lastUsedAt")
                .doesNotContainValue("never shown")
                .containsEntry("status", "ACTIVE").containsEntry("label", "Phone");
        assertThat(described.get(1)).containsOnlyKeys("id", "type", "status", "createdAt")
                .containsEntry("status", "PENDING");
    }

    @Test
    void theShortConstructorKnowsItsProvidersAndBackupCodes() {
        MfaFakes.Credentials credentials = new MfaFakes.Credentials();
        BackupCodes codes = new BackupCodes(credentials, new MfaFakes.Encryptor());
        FactorService service = new FactorService(new MfaFakes.Factors(), new MfaFakes.Users(), credentials, codes,
                List.of(new MfaFakes.TestProvider("totp")));
        service.setIds(dev.tsk.auth.core.id.IdAssigner.withDefaults());
        assertThat(service.supportedTypes()).containsExactly("TOTP");
        assertThat(service.backupCodes()).isSameAs(codes);
    }
}
