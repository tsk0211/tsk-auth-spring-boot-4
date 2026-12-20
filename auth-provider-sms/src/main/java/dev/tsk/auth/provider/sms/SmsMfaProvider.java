package dev.tsk.auth.provider.sms;

import dev.tsk.auth.core.mfa.CodeChallenges;
import dev.tsk.auth.core.mfa.TskCodeMfaProvider;
import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.SmsSender;
import dev.tsk.auth.core.util.SecureTokens;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.util.regex.Pattern;

/**
 * A phone number as a second factor: a numeric code is texted and typed back. Storing, binding, expiring and
 * checking the code is {@link CodeChallenges}; this class decides the number and hands the text to the
 * {@link SmsSender}. The code is never stored, returned or logged here.
 *
 * <p>Needs a master secret to key the code hash. See {@link LoggingSmsSender}: until an app registers a real
 * sender, nothing is delivered.
 */
public class SmsMfaProvider extends TskCodeMfaProvider {

    public static final String TYPE = "SMS";

    static final String PHONE = "phone";
    private static final Pattern E164 = Pattern.compile("^\\+[1-9][0-9]{6,14}$");

    private static final Logger log = LoggerFactory.getLogger(SmsMfaProvider.class);

    private final SmsSender sender;
    private final SmsMfaProperties props;

    public SmsMfaProvider(FactorStore factors, SmsSender sender, SmsMfaProperties props, byte[] key, Clock clock) {
        super(factors, key, "sms", PHONE, props.getCodeExpiryMinutes(), props.getMaxAttempts(),
                props.getResendCooldownSeconds(), clock);
        this.sender = sender;
        this.props  = props;
    }

    @Override
    public String mfaType() { return TYPE; }

    @Override
    protected String destination(BaseUser user, String requested) {
        String phone = normalize(requested != null && !requested.isBlank() ? requested : user.getPhoneNumber());
        if (phone == null) {
            throw new FactorException(Reason.INVALID_STATE, "A phone number in international format (+14155550123) is required");
        }
        return phone;
    }

    @Override
    protected String masked(String phone) { return mask(phone); }

    @Override
    protected String labelPrefix() { return "Phone "; }

    @Override
    protected boolean deliver(Factor factor, String phone, String binding, boolean persist) {
        boolean ok = codes.issue(factor, binding, persist, () -> SecureTokens.newDigits(props.getCodeLength()),
                code -> sender.send(phone, props.getSenderName() + " code: " + code));
        // Never the number or the code: only that it failed.
        if (!ok) log.warn("[tsk-auth] could not send an SMS second-factor code");
        return ok;
    }

    /** E.164 or null: spaces, dashes and parentheses are dropped; a leading "00" becomes "+". */
    static String normalize(String raw) {
        if (raw == null) return null;
        String s = raw.replaceAll("[\\s\\-().]", "");
        if (s.startsWith("00")) s = "+" + s.substring(2);
        return E164.matcher(s).matches() ? s : null;
    }

    static String mask(String phone) {
        return phone.substring(0, 3) + "*".repeat(Math.max(0, phone.length() - 5)) + phone.substring(phone.length() - 2);
    }
}
