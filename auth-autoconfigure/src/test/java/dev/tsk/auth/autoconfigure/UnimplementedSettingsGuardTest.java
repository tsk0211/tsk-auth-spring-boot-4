package dev.tsk.auth.autoconfigure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.env.MockEnvironment;

import static org.junit.jupiter.api.Assertions.*;

class UnimplementedSettingsGuardTest {

    @Test
    void nothingConfiguredPasses() {
        assertDoesNotThrow(() -> new UnimplementedSettingsGuard(new MockEnvironment()).afterPropertiesSet());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "tsk.auth.providers.passwordless.magic-link.enabled", "tsk.auth.providers.passwordless.email-otp.enabled",
            "tsk.auth.providers.passwordless.sms-otp.enabled", "tsk.auth.providers.saml.enabled",
            "tsk.auth.providers.webauthn.passkeys.enabled", "tsk.auth.providers.webauthn.qr-transfer.enabled"})
    void falseIsFineButTrueFailsStartupNamingTheSetting(String property) {
        assertDoesNotThrow(() -> new UnimplementedSettingsGuard(new MockEnvironment().withProperty(property, "false")).afterPropertiesSet());

        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new UnimplementedSettingsGuard(new MockEnvironment().withProperty(property, "true")).afterPropertiesSet());
        assertTrue(e.getMessage().contains(property), e.getMessage());
        assertTrue(e.getMessage().contains("not implemented"), e.getMessage());
    }

    @Test
    void everyParkedSettingIsCoveredByTheGuard() {
        // The six toggles that were commented out of AuthProperties.
        assertEquals(6, UnimplementedSettingsGuard.PARKED.size());
    }
}
