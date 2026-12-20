package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEmailNotificationPort.SecurityAlert;
import dev.tsk.auth.core.port.AuthNotificationPort.OtpChannel;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

class AsyncAuthEmailNotificationPortTest {

    /** Runs each task on the caller's thread and records its description. */
    static final class InlineExecutor extends EmailAsyncExecutor {
        final List<String> described = new ArrayList<>();
        InlineExecutor() { super(1, 1); }
        @Override public boolean submit(String description, Runnable task) {
            described.add(description);
            task.run();
            return true;
        }
    }

    private final AuthEmailNotificationPort delegate = mock(AuthEmailNotificationPort.class);
    private final InlineExecutor executor = new InlineExecutor();
    private final AsyncAuthEmailNotificationPort port = new AsyncAuthEmailNotificationPort(delegate, executor);

    @Test
    void everyMailGoesThroughTheExecutorToTheDelegate() {
        Instant at = Instant.parse("2026-12-19T10:00:00Z");
        SecurityAlert alert = new SecurityAlert(SecurityAlert.Kind.MFA_ENROLLED, "1.2.3.4", "Firefox", at);

        port.sendOtp("a@x.io", "123456", OtpChannel.EMAIL);
        port.sendMagicLink("a@x.io", "https://x.io/m");
        port.sendPasswordResetLink("a@x.io", "https://x.io/r");
        port.sendEmailVerification("a@x.io", "https://x.io/v", "C0DE");
        port.sendSecurityAlert("a@x.io", alert);
        port.sendEmailChangedNotice("old@x.io", "n***@x.io", at, "1.2.3.4");

        verify(delegate).sendOtp("a@x.io", "123456", OtpChannel.EMAIL);
        verify(delegate).sendMagicLink("a@x.io", "https://x.io/m");
        verify(delegate).sendPasswordResetLink("a@x.io", "https://x.io/r");
        verify(delegate).sendEmailVerification("a@x.io", "https://x.io/v", "C0DE");
        verify(delegate).sendSecurityAlert("a@x.io", alert);
        verify(delegate).sendEmailChangedNotice("old@x.io", "n***@x.io", at, "1.2.3.4");
        assertThat(executor.described).containsExactly("otp email", "magic-link email", "password-reset email",
                "verification email", "security-alert email", "email-changed notice");
        executor.close();
    }

    @Test
    void aNonEmailCodeIsHandedOverAtOnceWithoutTheExecutor() {
        port.sendOtp("+14155550123", "123456", OtpChannel.SMS);

        verify(delegate).sendOtp("+14155550123", "123456", OtpChannel.SMS);
        verifyNoMoreInteractions(delegate);
        assertThat(executor.described).isEmpty();
        executor.close();
    }
}
