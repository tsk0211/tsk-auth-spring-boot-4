package dev.tsk.auth.mailer.mfa;

import dev.tsk.auth.mailer.EmailVerificationProperties.Code.Charset;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class MfaEmailPropertiesTest {

    @Test
    void valuesAreKeptInsideSafeBounds() {
        MfaEmailProperties p = new MfaEmailProperties();
        assertThat(p.isEnabled()).isTrue();
        assertThat(p.getCodeCharset()).isEqualTo(Charset.ALPHANUMERIC);

        p.setEnabled(false);
        p.setCodeCharset(Charset.DIGITS);
        p.setCodeLength(1);
        p.setCodeExpiryMinutes(0);
        p.setMaxAttempts(-1);
        p.setResendCooldownSeconds(-30);

        assertThat(p.isEnabled()).isFalse();
        assertThat(p.getCodeCharset()).isEqualTo(Charset.DIGITS);
        assertThat(p.getCodeLength()).isEqualTo(4);
        assertThat(p.getCodeExpiryMinutes()).isEqualTo(1);
        assertThat(p.getMaxAttempts()).isEqualTo(1);
        assertThat(p.getResendCooldownSeconds()).isZero();

        p.setCodeLength(40);
        assertThat(p.getCodeLength()).isEqualTo(10);
    }
}
