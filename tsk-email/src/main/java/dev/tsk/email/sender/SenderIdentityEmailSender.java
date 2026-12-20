package dev.tsk.email.sender;

import dev.tsk.email.autoconfigure.TskEmailProperties;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.support.EmailAddresses;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Gives each message the sender identity configured for its {@link EmailMessage#type() type}, then hands it to the
 * transport. A message with no type, an unlisted type or an explicit sender goes through unchanged. Wrap your own
 * transport with {@link #wrap} so it follows {@code tsk.email.identities} too.
 */
public class SenderIdentityEmailSender implements EmailSender {

    private final EmailSender delegate;
    private final Map<String, TskEmailProperties.Identity> byType;

    private SenderIdentityEmailSender(EmailSender delegate, Map<String, TskEmailProperties.Identity> byType) {
        this.delegate = delegate;
        this.byType = byType;
    }

    /**
     * @return {@code delegate} itself when no identity is configured.
     * @throws IllegalStateException naming the property that is wrong, so that a bad setting stops startup.
     */
    public static EmailSender wrap(EmailSender delegate, Map<String, TskEmailProperties.Identity> identities) {
        if (identities.isEmpty()) return delegate;
        Map<String, TskEmailProperties.Identity> byType = new HashMap<>();
        identities.forEach((name, identity) -> {
            String key = "tsk.email.identities." + name;
            if (!EmailAddresses.isValid(identity.getAddress())) {
                throw new IllegalStateException(key + ".address is not a valid email address");
            }
            if (identity.getReplyTo() != null && !identity.getReplyTo().isBlank()
                    && !EmailAddresses.isValid(identity.getReplyTo())) {
                throw new IllegalStateException(key + ".reply-to is not a valid email address");
            }
            if (identity.getFromName() != null) EmailAddresses.rejectLineBreaks(key + ".from-name", identity.getFromName());
            if (identity.getTypes().isEmpty()) throw new IllegalStateException(key + ".types is empty");
            for (String type : identity.getTypes()) {
                if (byType.put(normalize(type), identity) != null) {
                    throw new IllegalStateException(key + ".types: " + type.trim() + " is already listed by an identity");
                }
            }
        });
        return new SenderIdentityEmailSender(delegate, byType);
    }

    private static String normalize(String type) {
        return type.trim().toUpperCase(Locale.ROOT);
    }

    @Override
    public void send(EmailMessage message) {
        TskEmailProperties.Identity identity = message.type() == null || message.from() != null
                ? null : byType.get(normalize(message.type()));
        if (identity == null) {
            delegate.send(message);
            return;
        }
        EmailMessage.Builder b = message.toBuilder().from(identity.getAddress(), identity.getFromName());
        if (message.replyTo() == null && identity.getReplyTo() != null && !identity.getReplyTo().isBlank()) {
            b.replyTo(identity.getReplyTo());
        }
        delegate.send(b.build());
    }

    @Override
    public String name() {
        return delegate.name();
    }
}
