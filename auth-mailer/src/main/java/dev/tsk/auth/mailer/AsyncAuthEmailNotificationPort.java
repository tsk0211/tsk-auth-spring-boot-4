package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.email.async.EmailAsyncExecutor;

import java.time.Instant;

/**
 * Hands every send to the shared {@link EmailAsyncExecutor} and returns immediately.
 *
 * This keeps forgot-password's response time independent of whether the address exists (the controller calls
 * the port only for real accounts) and keeps template lookup and SMTP latency out of the request. Failures are
 * logged by the executor instead of thrown to the caller, which is what the callers want: a mail failure must
 * never fail the flow that triggered it.
 */
public class AsyncAuthEmailNotificationPort implements AuthEmailNotificationPort {

    private final AuthEmailNotificationPort delegate;
    private final EmailAsyncExecutor executor;

    public AsyncAuthEmailNotificationPort(AuthEmailNotificationPort delegate, EmailAsyncExecutor executor) {
        this.delegate = delegate;
        this.executor = executor;
    }

    @Override
    public void sendOtp(String destination, String code, OtpChannel channel) {
        if (channel != OtpChannel.EMAIL) { delegate.sendOtp(destination, code, channel); return; } // fail fast, synchronously
        executor.submit("otp email", () -> delegate.sendOtp(destination, code, channel));
    }

    @Override
    public void sendMagicLink(String email, String link) {
        executor.submit("magic-link email", () -> delegate.sendMagicLink(email, link));
    }

    @Override
    public void sendPasswordResetLink(String email, String link) {
        executor.submit("password-reset email", () -> delegate.sendPasswordResetLink(email, link));
    }

    @Override
    public void sendEmailVerification(String email, String link, String code) {
        executor.submit("verification email", () -> delegate.sendEmailVerification(email, link, code));
    }

    @Override
    public void sendSecurityAlert(String email, SecurityAlert alert) {
        executor.submit("security-alert email", () -> delegate.sendSecurityAlert(email, alert));
    }

    @Override
    public void sendEmailChangedNotice(String oldEmail, String maskedNewEmail, Instant at, String ip) {
        executor.submit("email-changed notice", () -> delegate.sendEmailChangedNotice(oldEmail, maskedNewEmail, at, ip));
    }
}
