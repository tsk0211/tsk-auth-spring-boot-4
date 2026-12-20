package dev.tsk.auth.mailer;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MailerConfigurationValidatorTest {

    private static final String SECRET = java.util.Base64.getEncoder().encodeToString("master-secret-master-secret-1234".getBytes());

    private MailerProperties mailer = Fixtures.props();
    private EmailVerificationProperties verification = Fixtures.verificationProps();
    private MockEnvironment env = new MockEnvironment().withProperty("tsk.email.provider", "smtp").withProperty("tsk.auth.jwt.master-secret", SECRET);

    private void validate() {
        new MailerConfigurationValidator(mailer, verification, env).afterPropertiesSet();
    }

    @Test
    void aCompleteConfigurationPasses() {
        assertThatCode(this::validate).doesNotThrowAnyException();
    }

    @Test
    void noProviderNeedsNothingElse() {
        env = new MockEnvironment();
        mailer = new MailerProperties();
        verification = new EmailVerificationProperties();
        assertThatCode(this::validate).doesNotThrowAnyException();
    }

    @Test
    void strictModeWithoutAProviderOnlyWarns() {
        env = new MockEnvironment().withProperty("tsk.auth.security.require-verified-email", "true");
        assertThatCode(this::validate).doesNotThrowAnyException();
    }

    @Test
    void hardIsRefusedWithAPointerToTheRealSwitch() {
        verification.setRequired(EmailVerificationProperties.Required.HARD);
        assertThatThrownBy(this::validate).hasMessageContaining("HARD").hasMessageContaining("require-verified-email");
    }

    @Test
    void aRealProviderNeedsTheFrontendUrl() {
        verification.setUrlBase(null);
        assertThatThrownBy(this::validate).hasMessageContaining("url-base");
        verification.setRequired(EmailVerificationProperties.Required.OFF);
        assertThatThrownBy(this::validate).hasMessageContaining("invitations");   // invitations need it too
        mailer.getInvitation().setEnabled(false);
        assertThatCode(this::validate).doesNotThrowAnyException();
    }

    @Test
    void nonCriticalMailMustCarryAWayToStop() {
        mailer.getUnsubscribe().setPageUrl(null);
        assertThatThrownBy(this::validate).hasMessageContaining("unsubscribe.page-url").hasMessageContaining("enabled=false");
        mailer.getUnsubscribe().setEnabled(false);
        assertThatCode(this::validate).doesNotThrowAnyException();       // hint-only is allowed
    }

    @Test
    void unsubscribeAndCodeModeNeedTheMasterSecret() {
        env = new MockEnvironment().withProperty("tsk.email.provider", "smtp");
        assertThatThrownBy(this::validate).hasMessageContaining("master secret");
        mailer.getUnsubscribe().setEnabled(false);
        verification.setMode(EmailVerificationProperties.Mode.CODE);
        assertThatThrownBy(this::validate).hasMessageContaining("master secret");
        verification.setMode(EmailVerificationProperties.Mode.LINK);
        assertThatThrownBy(this::validate).hasMessageContaining("invitation");
        mailer.getInvitation().setEnabled(false);
        assertThatCode(this::validate).doesNotThrowAnyException();
    }

    @Test
    void codeAndInvitationSettingsAreChecked() {
        verification.getCode().setLength(3);
        assertThatThrownBy(this::validate).hasMessageContaining("code.length");
        verification = Fixtures.verificationProps();
        verification.getCode().setLength(11);
        assertThatThrownBy(this::validate).hasMessageContaining("code.length");
        verification = Fixtures.verificationProps();
        verification.getCode().setCheckTagLength(9);
        assertThatThrownBy(this::validate).hasMessageContaining("check-tag-length");
        verification = Fixtures.verificationProps();
        verification.getCode().setHandleSameSite("Sideways");
        assertThatThrownBy(this::validate).hasMessageContaining("handle-same-site");
        verification = Fixtures.verificationProps();
        mailer.getInvitation().setExpiryHours(0);
        assertThatThrownBy(this::validate).hasMessageContaining("expiry-hours");
        mailer = Fixtures.props();
        mailer.getInvitation().setLinkPath("accept");
        assertThatThrownBy(this::validate).hasMessageContaining("link-path");
        mailer = Fixtures.props();
        assertThatCode(this::validate).doesNotThrowAnyException();
    }

    @Test
    void badValuesAreNamed() {
        mailer.setPreferencesHint(" ");
        assertThatThrownBy(this::validate).hasMessageContaining("preferences-hint");
        mailer = Fixtures.props();
        mailer.setPreferencesHint("line one\nBcc: x@y.com");
        assertThatThrownBy(this::validate).hasMessageContaining("preferences-hint");
        mailer = Fixtures.props();
        mailer.setSecureAccountUrl("javascript:alert(1)");
        assertThatThrownBy(this::validate).hasMessageContaining("secure-account-url");
        mailer = Fixtures.props();
        mailer.getUnsubscribe().setTokenExpiryDays(0);
        assertThatThrownBy(this::validate).hasMessageContaining("token-expiry-days");
        mailer = Fixtures.props();
        verification.setLinkPath("verify");
        assertThatThrownBy(this::validate).hasMessageContaining("link-path");
        verification = Fixtures.verificationProps();
        verification.setMaxCodeAttempts(0);
        assertThatThrownBy(this::validate).hasMessageContaining("max-code-attempts");
    }
}
