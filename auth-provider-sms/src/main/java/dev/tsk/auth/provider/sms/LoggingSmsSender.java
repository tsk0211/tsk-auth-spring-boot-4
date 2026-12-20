package dev.tsk.auth.provider.sms;

import dev.tsk.auth.core.port.SmsSender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The default {@link SmsSender}: sends nothing. For a developer it writes the message to the log so the code can be
 * read; anywhere else the message is withheld, because it holds a login code and a log file is not a safe place for one.
 * Either way nothing is delivered, so users cannot complete an SMS second factor until the application registers its
 * own {@link SmsSender} bean.
 *
 * <p>The message is shown only when {@code revealMessages} is true: the auto-configuration sets it for a
 * {@code dev} or {@code local} Spring profile, or when {@code tsk.auth.providers.mfa.sms.log-codes=true}.
 */
public class LoggingSmsSender implements SmsSender {

    private static final Logger log = LoggerFactory.getLogger(LoggingSmsSender.class);

    private final boolean revealMessages;

    /** Withholds the message (the safe default). */
    public LoggingSmsSender() {
        this(false);
    }

    public LoggingSmsSender(boolean revealMessages) {
        this.revealMessages = revealMessages;
    }

    @Override
    public void send(String phoneNumber, String message) {
        if (revealMessages) {
            log.warn("[tsk-auth] SMS STUB, nothing was sent. To {}: {}  (register your own SmsSender bean for real delivery)",
                    mask(phoneNumber), message);
        } else {
            log.error("[tsk-auth] SMS STUB: a code for {} was NOT delivered and is not shown here. Register your own SmsSender bean "
                    + "for real delivery (or activate the dev/local profile, or set tsk.auth.providers.mfa.sms.log-codes=true, "
                    + "to read codes in the log while developing).", mask(phoneNumber));
        }
    }

    static String mask(String phone) {
        if (phone == null || phone.length() < 5) return "****";
        return phone.substring(0, 3) + "*".repeat(phone.length() - 5) + phone.substring(phone.length() - 2);
    }
}
