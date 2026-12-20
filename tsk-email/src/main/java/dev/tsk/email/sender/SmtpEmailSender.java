package dev.tsk.email.sender;

import dev.tsk.email.message.Attachment;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.message.InlineImage;
import dev.tsk.email.support.EmailAddresses;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;

import java.nio.charset.StandardCharsets;

/**
 * SMTP transport on top of Spring's {@link JavaMailSender}, configured through the standard
 * {@code spring.mail.*} properties (see the README for a Gmail example).
 *
 * Builds a UTF-8 multipart message: plain text and HTML alternatives, inline images and attachments.
 * Failures are rethrown as {@link EmailDeliveryException} carrying only the exception class, because
 * Jakarta Mail and Spring messages can include the recipient or the server response.
 */
public class SmtpEmailSender implements EmailSender {

    private static final Logger log = LoggerFactory.getLogger(SmtpEmailSender.class);

    private final JavaMailSender mailSender;
    private final String fromAddress;
    private final String fromName;

    public SmtpEmailSender(JavaMailSender mailSender, String fromAddress, String fromName) {
        EmailAddresses.rejectLineBreaks("from-address", fromAddress);
        EmailAddresses.rejectLineBreaks("from-name", fromName);
        if (!EmailAddresses.isValid(fromAddress)) {
            throw new IllegalArgumentException("tsk.email.from-address is not a valid email address");
        }
        this.mailSender = mailSender;
        this.fromAddress = fromAddress;
        this.fromName = fromName == null ? "" : fromName;
        applyTimeoutDefaults(mailSender);
    }

    /**
     * Jakarta Mail has no timeouts by default, so a stalled SMTP server would hang the sending thread
     * forever. Set conservative ones unless the operator already chose their own.
     */
    private static void applyTimeoutDefaults(JavaMailSender sender) {
        if (sender instanceof JavaMailSenderImpl impl) {
            var props = impl.getJavaMailProperties();
            props.putIfAbsent("mail.smtp.connectiontimeout", "5000");
            props.putIfAbsent("mail.smtp.timeout", "10000");
            props.putIfAbsent("mail.smtp.writetimeout", "10000");
        }
    }

    @Override
    public void send(EmailMessage message) {
        try {
            MimeMessage mime = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(mime, MimeMessageHelper.MULTIPART_MODE_MIXED_RELATED,
                    StandardCharsets.UTF_8.name());
            helper.setFrom(new InternetAddress(
                    message.from() != null ? message.from() : fromAddress,
                    message.fromName() != null ? message.fromName() : fromName,
                    StandardCharsets.UTF_8.name()));
            helper.setTo(message.to().toArray(String[]::new));
            if (!message.cc().isEmpty()) helper.setCc(message.cc().toArray(String[]::new));
            if (!message.bcc().isEmpty()) helper.setBcc(message.bcc().toArray(String[]::new));
            if (message.replyTo() != null) helper.setReplyTo(message.replyTo());
            helper.setSubject(message.subject());
            if (message.html() != null) {
                helper.setText(message.text() != null ? message.text() : "", message.html());
            } else {
                helper.setText(message.text(), false);
            }
            for (InlineImage image : message.inlineImages()) {
                helper.addInline(image.contentId(), new ByteArrayResource(image.content()), image.contentType());
            }
            for (Attachment attachment : message.attachments()) {
                helper.addAttachment(attachment.filename(), new ByteArrayResource(attachment.content()), attachment.contentType());
            }
            for (var header : message.headers().entrySet()) {
                mime.addHeader(header.getKey(), header.getValue());
            }
            mailSender.send(mime);
            log.debug("[tsk-email] Sent '{}' to {} via smtp", message.subject(), EmailAddresses.mask(message.primaryRecipient()));
        } catch (Exception e) {
            if (malformed(e)) throw new EmailDeliveryException(name(), "malformed-message", true);
            boolean permanent = rejectedEveryRecipient(e);
            throw new EmailDeliveryException(name(), permanent ? "recipient-rejected" : e.getClass().getSimpleName(), permanent);
        }
    }

    /**
     * True when the message itself cannot be built or parsed (a bad address, a broken header), so sending the same
     * message again would fail the same way.
     */
    static boolean malformed(Throwable e) {
        java.util.Set<Throwable> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (Throwable t = e; t != null && seen.add(t); t = t.getCause()) {
            if (t instanceof jakarta.mail.internet.AddressException
                    || t instanceof org.springframework.mail.MailParseException
                    || t instanceof org.springframework.mail.MailPreparationException) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when the server refused every address with a permanent (5xx) reply, so a retry would be refused too.
     * Spring wraps Jakarta Mail's {@code SendFailedException} inside a {@code MailSendException}, so walk the
     * causes and the per-message failures.
     */
    static boolean rejectedEveryRecipient(Throwable e) {
        java.util.Deque<Throwable> todo = new java.util.ArrayDeque<>();
        java.util.Set<Throwable> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        todo.add(e);
        while (!todo.isEmpty()) {
            Throwable t = todo.poll();
            if (!seen.add(t)) continue;
            if (t instanceof jakarta.mail.SendFailedException sf) {
                boolean someRejected = sf.getInvalidAddresses() != null && sf.getInvalidAddresses().length > 0;
                boolean noneAccepted = empty(sf.getValidSentAddresses()) && empty(sf.getValidUnsentAddresses());
                if (someRejected && noneAccepted && permanentReply(sf)) return true;
            }
            if (t instanceof org.springframework.mail.MailSendException mse) {
                todo.addAll(mse.getFailedMessages().values());
            }
            if (t instanceof jakarta.mail.MessagingException me && me.getNextException() != null) todo.add(me.getNextException());
            if (t.getCause() != null) todo.add(t.getCause());
        }
        return false;
    }

    private static boolean empty(Object[] a) {
        return a == null || a.length == 0;
    }

    /** Angus Mail's SMTP exceptions carry the reply code; without one, assume the rejection is permanent. */
    private static boolean permanentReply(Exception e) {
        for (Exception x = e; x != null; x = x instanceof jakarta.mail.MessagingException m ? m.getNextException() : null) {
            try {
                Object code = x.getClass().getMethod("getReturnCode").invoke(x);
                if (code instanceof Integer c && c > 0) return c >= 500;
            } catch (ReflectiveOperationException ignored) {
                // not an SMTP exception; look at the next one
            }
        }
        return true;
    }

    @Override
    public String name() {
        return "smtp";
    }
}
