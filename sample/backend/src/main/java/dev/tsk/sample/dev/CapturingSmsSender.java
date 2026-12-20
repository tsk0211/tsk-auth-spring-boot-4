package dev.tsk.sample.dev;

import dev.tsk.auth.core.port.SmsSender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * HOW TO PLUG IN YOUR OWN SMS PROVIDER.
 *
 * <p>The library only ships a sender that writes the code to the log. To deliver real texts, register a bean that
 * implements {@link SmsSender} (one method) and call your provider (Twilio, SNS, ...) from it. The library uses
 * your bean instead of its own. This sample's version stores the message in {@link DevOutbox} so the code can be
 * read from {@code GET /dev/outbox}.
 */
@Component
@ConditionalOnProperty(name = "sample.dev-outbox.enabled", havingValue = "true")
public class CapturingSmsSender implements SmsSender {

    private static final Logger log = LoggerFactory.getLogger(CapturingSmsSender.class);

    private final DevOutbox outbox;

    public CapturingSmsSender(DevOutbox outbox) {
        this.outbox = outbox;
    }

    @Override
    public void send(String phoneNumber, String message) {
        log.warn("[sample] SMS to {}: {}", phoneNumber, message);
        outbox.add("SMS", phoneNumber, null, message);
    }
}
