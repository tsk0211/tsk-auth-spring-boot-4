package dev.tsk.auth.mailer.mfa;

import dev.tsk.auth.core.mfa.CodeChallenges;
import dev.tsk.auth.core.mfa.TskCodeMfaProvider;
import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.AuthNotificationPort.OtpChannel;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.mailer.EmailVerificationProperties;
import dev.tsk.auth.mailer.verification.VerificationCodes;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;

/**
 * An email address as a second factor: a short code is mailed and typed back. Storing, binding, expiring and
 * checking the code is {@link CodeChallenges} (see it for the security properties); this class decides the
 * address and sends the mail. The code is never stored, returned or logged.
 *
 * <p>Delivery uses the mailer's {@code OTP} template (editable like any other).
 */
public class EmailMfaProvider extends TskCodeMfaProvider {

    public static final String TYPE = "EMAIL";

    static final String ADDRESS = "address";

    private static final Logger log = LoggerFactory.getLogger(EmailMfaProvider.class);

    private final AuthNotificationPort mail;
    private final MfaEmailProperties props;

    public EmailMfaProvider(FactorStore factors, AuthNotificationPort mail, MfaEmailProperties props, byte[] key, Clock clock) {
        super(factors, key, "email", ADDRESS, props.getCodeExpiryMinutes(), props.getMaxAttempts(),
                props.getResendCooldownSeconds(), clock);
        this.mail  = mail;
        this.props = props;
    }

    @Override
    public String mfaType() { return TYPE; }

    @Override
    protected String destination(BaseUser user, String requested) {
        String address = EmailAddresses.normalize(requested != null && !requested.isBlank() ? requested : user.getEmail());
        if (!EmailAddresses.isValid(address)) {
            throw new FactorException(Reason.INVALID_STATE, "A valid email address is required");
        }
        return address;
    }

    @Override
    protected String masked(String address) { return EmailAddresses.mask(address); }

    @Override
    protected String labelPrefix() { return "Email "; }

    @Override
    protected boolean deliver(Factor factor, String address, String binding, boolean persist) {
        EmailVerificationProperties.Code shape = new EmailVerificationProperties.Code();
        shape.setLength(props.getCodeLength());
        shape.setCharset(props.getCodeCharset());
        boolean ok = codes.issue(factor, binding, persist, () -> VerificationCodes.generate(shape),
                code -> mail.sendOtp(address, code, OtpChannel.EMAIL));
        // Never the address or the code: only that it failed.
        if (!ok) log.warn("[tsk-auth] could not send an email second-factor code");
        return ok;
    }
}
