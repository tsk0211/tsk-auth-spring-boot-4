package dev.tsk.auth.core.util;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class MaskAndKeyTest {

    @Test
    void emailsKeepOnlyTheirFirstLettersAndDomain() {
        assertThat(MaskUtil.maskEmail("tushar@example.com")).isEqualTo("tu*****@example.com");
        assertThat(MaskUtil.maskEmail("ab@example.com")).isEqualTo("a*****@example.com");
        assertThat(MaskUtil.maskEmail("not-an-email")).isEqualTo("****");
        assertThat(MaskUtil.maskEmail(null)).isEqualTo("****");
    }

    @Test
    void idsAndSecretsAreHidden() {
        assertThat(MaskUtil.maskId(null)).isEqualTo("(none)");
        assertThat(MaskUtil.maskId(" ")).isEqualTo("(none)");
        assertThat(MaskUtil.maskId("short")).isEqualTo("****");
        assertThat(MaskUtil.maskId("US1234567890")).isEqualTo("US12...90");
        assertThat(MaskUtil.maskSecret(null)).isEqualTo("(none)");
        assertThat(MaskUtil.maskSecret("")).isEqualTo("(none)");
        assertThat(MaskUtil.maskSecret("s3cret")).isEqualTo("****");
    }

    @Test
    void derivedKeysDependOnTheMasterAndThePurpose() {
        String master = Base64.getEncoder().encodeToString("a master secret of 32 bytes!!!!!".getBytes(StandardCharsets.UTF_8));
        byte[] mfa = KeyDerivation.derive(master, "mfa");
        assertThat(mfa).hasSize(64);
        assertThat(KeyDerivation.derive(" " + master + "\n", "mfa")).isEqualTo(mfa);
        assertThat(KeyDerivation.derive(master, "ids")).isNotEqualTo(mfa);
        assertThat(KeyDerivation.derive(null, "mfa")).isNull();
        assertThat(KeyDerivation.derive(" ", "mfa")).isNull();
    }
}
