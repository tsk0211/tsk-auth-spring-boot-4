package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
import dev.tsk.email.message.EmailMessage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class AuthMailServiceTest {

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:15:00Z"));
    private final Fixtures.RecordingSender sender = new Fixtures.RecordingSender();
    private MailerProperties props;
    private AuthMailService mail;

    @BeforeEach
    void setUp() {
        props = Fixtures.props();
        mail = Fixtures.mail(sender, props, clock);
    }

    private AuthMailService.EventMail event(EventType type, EventSeverity severity, String name) {
        return new AuthMailService.EventMail("alice@example.com", "u1", name, "alice@example.com", type, severity,
                clock.instant(), "203.0.113.7", "Chrome on Windows",
                Fixtures.meta("location", "Pune, Maharashtra, India", "city", "Pune", "region", "Maharashtra", "country", "India"));
    }

    @Test
    void everyMailCarriesItsTypeSoASenderCanBeChosen() {
        mail.sendEmailVerification("alice@example.com", "https://app.test/v?t=1", "123456");
        assertThat(sender.last().type()).isEqualTo("VERIFY_EMAIL");

        mail.sendPasswordResetLink("alice@example.com", "https://app.test/r?t=1");
        assertThat(sender.last().type()).isEqualTo("PASSWORD_RESET");

        mail.sendEvent(event(EventType.NEW_DEVICE_LOGIN, EventSeverity.MEDIUM, "Alice"));
        assertThat(sender.last().type()).isEqualTo("NEW_DEVICE_LOGIN");
    }

    @Test
    void aMediumEventCarriesTheHintTheUnsubscribeLinkAndOneClickHeaders() {
        mail.sendEvent(event(EventType.NEW_DEVICE_LOGIN, EventSeverity.MEDIUM, "Alice"));
        EmailMessage m = sender.last();

        assertThat(m.subject()).isEqualTo("New sign-in to your My App account");
        assertThat(m.text()).contains("Near: Pune, Maharashtra, India").contains("Chrome on Windows")
                .contains(MailerProperties.DEFAULT_PREFERENCES_HINT).contains("Unsubscribe from these emails: https://app.test/unsubscribe?token=");
        assertThat(m.html()).contains("Critical only").contains("Unsubscribe from these emails");
        assertThat(m.headers()).containsKeys("List-Unsubscribe", "List-Unsubscribe-Post");
        assertThat(m.headers().get("List-Unsubscribe-Post")).isEqualTo("List-Unsubscribe=One-Click");
        assertThat(m.headers().get("List-Unsubscribe")).startsWith("<https://api.test/v1/auth/notifications/optouts?token=").endsWith(">");

        // The link's token is genuine and belongs to this user.
        Matcher t = Pattern.compile("unsubscribe\\?token=([A-Za-z0-9_.-]+)").matcher(m.text());
        assertThat(t.find()).isTrue();
        assertThat(new UnsubscribeTokens(Fixtures.KEY, clock).verify(t.group(1))).contains("u1");
    }

    @Test
    void aCriticalEventNeverCarriesAnUnsubscribeLinkOnlyASecureYourAccountNotice() {
        mail.sendEvent(event(EventType.PASSWORD_CHANGED, EventSeverity.CRITICAL, "Alice"));
        EmailMessage m = sender.last();

        assertThat(m.subject()).isEqualTo("Your My App password was changed");
        assertThat(m.text()).contains("SECURITY NOTICE").contains("https://app.test/security")
                .doesNotContain("Unsubscribe").doesNotContain(MailerProperties.DEFAULT_PREFERENCES_HINT);
        assertThat(m.html()).contains("Security notice").contains("secure your account now");
        assertThat(m.headers()).isEmpty();
    }

    @Test
    void criticalWithoutASecureUrlStillTellsThemWhatToDo() {
        props.setSecureAccountUrl(null);
        mail.sendEvent(event(EventType.MFA_REMOVED, EventSeverity.CRITICAL, null));
        assertThat(sender.last().text()).contains("change your password and contact your administrator");
    }

    @Test
    void withoutAnOneClickUrlThereAreNoListUnsubscribeHeadersButTheFooterLinkStays() {
        props.getUnsubscribe().setOneClickUrl(null);
        mail.sendEvent(event(EventType.PIN_CHANGED, EventSeverity.MEDIUM, "Alice"));
        assertThat(sender.last().headers()).isEmpty();
        assertThat(sender.last().text()).contains("Unsubscribe from these emails");
    }

    @Test
    void withUnsubscribeOffOnlyTheHintIsSent() {
        props.getUnsubscribe().setEnabled(false);
        mail.sendEvent(event(EventType.PIN_CHANGED, EventSeverity.MEDIUM, "Alice"));
        assertThat(sender.last().text()).contains(MailerProperties.DEFAULT_PREFERENCES_HINT).doesNotContain("Unsubscribe from");
        assertThat(sender.last().headers()).isEmpty();
    }

    @Test
    void theHintIsConfigurableAndEscapedInHtml() {
        props.setPreferencesHint("Stop <these> emails in Settings");
        mail.sendEvent(event(EventType.PIN_CHANGED, EventSeverity.MEDIUM, "Alice"));
        assertThat(sender.last().html()).contains("Stop &lt;these&gt; emails in Settings");
    }

    @Test
    void eventsWithoutADedicatedTemplateUseTheGenericOne() {
        mail.sendEvent(event(EventType.ROLE_ASSIGNED, EventSeverity.MEDIUM, "Alice"));
        assertThat(sender.last().subject()).isEqualTo("Role assigned on your My App account");
        assertThat(sender.last().text()).contains("A role was assigned to your account.");
    }

    @Test
    void namesAreEscapedInHtml() {
        mail.sendEvent(event(EventType.PIN_SET, EventSeverity.MEDIUM, "<script>alert(1)</script>"));
        assertThat(sender.last().html()).doesNotContain("<script>").contains("&lt;script&gt;");
    }

    @Test
    void theWelcomeMailSaysTheAccountIsReady() {
        mail.sendEvent(event(EventType.USER_CREATED, EventSeverity.MEDIUM, "Alice"));
        EmailMessage m = sender.last();
        assertThat(m.subject()).isEqualTo("Welcome to My App");
        assertThat(m.text()).contains("registered and ready to use").contains("https://app.test/login");
        assertThat(m.text()).contains("Unsubscribe from these emails");   // MEDIUM: must be stoppable
    }

    @Test
    void transactionalMailHasNoAlertFooter() {
        mail.sendEmailVerification("alice@example.com", "https://app.test/auth/verify-email?token=T", "123456");
        EmailMessage m = sender.last();
        assertThat(m.subject()).isEqualTo("Verify your email for My App");
        assertThat(m.text()).contains("https://app.test/auth/verify-email?token=T").contains("123456")
                .contains("1 day").contains("10 minutes").doesNotContain("Unsubscribe").doesNotContain("SECURITY NOTICE");
        assertThat(m.headers()).isEmpty();

        mail.sendPasswordResetLink("alice@example.com", "https://app.test/reset?token=R");
        assertThat(sender.last().text()).contains("https://app.test/reset?token=R").contains("15 minutes");
        mail.sendMagicLink("alice@example.com", "https://app.test/magic?token=M");
        assertThat(sender.last().text()).contains("https://app.test/magic?token=M");
        mail.sendOtp("alice@example.com", "654321", AuthEmailNotificationPort.OtpChannel.EMAIL);
        assertThat(sender.last().text()).contains("654321");
    }

    @Test
    void verificationLinkOnlyOrCodeOnlyBothWork() {
        mail.sendEmailVerification("alice@example.com", "https://app.test/v?token=T", null);
        assertThat(sender.last().text()).contains("https://app.test/v?token=T").doesNotContain("verification code");
        mail.sendEmailVerification("alice@example.com", null, "999999");
        assertThat(sender.last().text()).contains("999999").doesNotContain("Verify your email:");
    }

    @Test
    void nonEmailOtpChannelsAreRefused() {
        org.junit.jupiter.api.Assertions.assertThrows(UnsupportedOperationException.class,
                () -> mail.sendOtp("+15551234567", "123456", AuthEmailNotificationPort.OtpChannel.SMS));
    }

    @Test
    void theOldAddressIsToldWhereTheEmailWentWithoutLeakingIt() {
        mail.sendEmailChangedNotice("old@example.com", "n***@example.com", clock.instant(), "203.0.113.7");
        EmailMessage m = sender.last();
        assertThat(m.primaryRecipient()).isEqualTo("old@example.com");
        assertThat(m.subject()).isEqualTo("The email address on your My App account was changed");
        assertThat(m.text()).contains("n***@example.com").contains("SECURITY NOTICE").doesNotContain("Unsubscribe");
    }

    @Test
    void theLegacySecurityAlertPathStillWorks() {
        mail.sendSecurityAlert("alice@example.com", new AuthEmailNotificationPort.SecurityAlert(
                AuthEmailNotificationPort.SecurityAlert.Kind.PASSWORD_CHANGED, "203.0.113.7", "Chrome", clock.instant()));
        assertThat(sender.last().subject()).isEqualTo("Your My App password was changed");
    }

    @Test
    void nothingSensitiveEndsUpInTheMessageToString() {
        mail.sendEmailVerification("alice@example.com", "https://app.test/v?token=SECRET", "424242");
        assertThat(sender.last().toString()).doesNotContain("SECRET").doesNotContain("424242").doesNotContain("alice@");
    }

    @Test
    void humanisesDurations() {
        assertThat(AuthMailService.humanMinutes(1)).isEqualTo("1 minute");
        assertThat(AuthMailService.humanMinutes(15)).isEqualTo("15 minutes");
        assertThat(AuthMailService.humanMinutes(60)).isEqualTo("1 hour");
        assertThat(AuthMailService.humanMinutes(90)).isEqualTo("90 minutes");
        assertThat(AuthMailService.humanMinutes(1440)).isEqualTo("1 day");
        assertThat(AuthMailService.humanMinutes(2880)).isEqualTo("2 days");
    }
}
