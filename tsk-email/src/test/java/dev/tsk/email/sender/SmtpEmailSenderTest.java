package dev.tsk.email.sender;

import dev.tsk.email.message.Attachment;
import dev.tsk.email.message.EmailMessage;
import jakarta.mail.Message;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.Test;
import org.springframework.mail.MailException;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SmtpEmailSenderTest {

    static class CapturingMailSender extends JavaMailSenderImpl {
        MimeMessage sent;
        boolean fail;

        @Override
        public void send(MimeMessage mimeMessage) throws MailException {
            if (fail) throw new MailSendException("server said no to alice@example.com with token SECRET");
            sent = mimeMessage;
        }
    }

    private static void fileNames(Part p, List<String> out) throws Exception {
        if (p.isMimeType("multipart/*")) {
            Multipart mp = (Multipart) p.getContent();
            for (int i = 0; i < mp.getCount(); i++) fileNames(mp.getBodyPart(i), out);
        } else if (p.getFileName() != null) {
            out.add(p.getFileName());
        }
    }

    @Test
    void buildsAMultipartMessageWithHeadersAndAttachments() throws Exception {
        CapturingMailSender mail = new CapturingMailSender();
        SmtpEmailSender sender = new SmtpEmailSender(mail, "noreply@app.test", "My App");

        sender.send(EmailMessage.builder().to("alice@example.com").cc("bob@example.com").replyTo("help@app.test")
                .subject("Hello").html("<p>Hi</p>").text("Hi")
                .header("List-Unsubscribe", "<https://app.test/u/abc>")
                .header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")
                .attachment(new Attachment("report.txt", "text/plain", new byte[]{1, 2, 3})).build());

        MimeMessage sent = mail.sent;
        sent.saveChanges();
        assertThat(sent.getSubject()).isEqualTo("Hello");
        InternetAddress from = (InternetAddress) sent.getFrom()[0];
        assertThat(from.getAddress()).isEqualTo("noreply@app.test");
        assertThat(from.getPersonal()).isEqualTo("My App");
        assertThat(sent.getRecipients(Message.RecipientType.TO)[0].toString()).contains("alice@example.com");
        assertThat(sent.getRecipients(Message.RecipientType.CC)[0].toString()).contains("bob@example.com");
        assertThat(sent.getHeader("List-Unsubscribe")[0]).isEqualTo("<https://app.test/u/abc>");
        assertThat(sent.getHeader("List-Unsubscribe-Post")[0]).isEqualTo("List-Unsubscribe=One-Click");
        List<String> names = new ArrayList<>();
        fileNames(sent, names);
        assertThat(names).containsExactly("report.txt");
        assertThat(sent.isMimeType("multipart/*")).isTrue();
    }

    @Test
    void textOnlyMessagesWork() throws Exception {
        CapturingMailSender mail = new CapturingMailSender();
        new SmtpEmailSender(mail, "noreply@app.test", "").send(EmailMessage.builder().to("a@b.com").subject("S").text("plain").build());
        assertThat(mail.sent.getSubject()).isEqualTo("S");
    }

    @Test
    void failureCarriesOnlyTheExceptionClass() {
        CapturingMailSender mail = new CapturingMailSender();
        mail.fail = true;
        SmtpEmailSender sender = new SmtpEmailSender(mail, "noreply@app.test", "My App");
        assertThatThrownBy(() -> sender.send(EmailMessage.of("alice@example.com", "Hi", null, "t")))
                .isInstanceOf(EmailDeliveryException.class)
                .hasMessage("Email delivery failed via smtp: MailSendException")
                .hasMessageNotContaining("alice").hasMessageNotContaining("SECRET");
    }

    @Test
    void rejectsBadFromSettings() {
        CapturingMailSender mail = new CapturingMailSender();
        assertThatThrownBy(() -> new SmtpEmailSender(mail, "not-an-address", "x")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SmtpEmailSender(mail, "a@b.com", "App\r\nBcc: x@y.com")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void setsTimeoutDefaultsWithoutOverridingOperatorChoice() {
        CapturingMailSender mail = new CapturingMailSender();
        mail.getJavaMailProperties().put("mail.smtp.timeout", "1234");
        new SmtpEmailSender(mail, "a@b.com", "x");
        assertThat(mail.getJavaMailProperties()).containsEntry("mail.smtp.timeout", "1234")
                .containsKey("mail.smtp.connectiontimeout");
    }

    @Test
    void aMessageThatCannotBeBuiltFailsForGood() {
        JavaMailSenderImpl mail = new JavaMailSenderImpl() {
            @Override
            public void send(MimeMessage m) throws MailException {
                throw new org.springframework.mail.MailPreparationException("could not build");
            }
        };
        SmtpEmailSender sender = new SmtpEmailSender(mail, "noreply@app.test", "My App");
        assertThatThrownBy(() -> sender.send(EmailMessage.of("alice@example.com", "Hi", null, "t")))
                .isInstanceOfSatisfying(EmailDeliveryException.class, e -> assertThat(e.permanent()).isTrue());
    }

    @Test
    void parseAndPreparationErrorsArePermanentButAPlainSendFailureIsNot() {
        assertThat(SmtpEmailSender.malformed(new org.springframework.mail.MailParseException("bad"))).isTrue();
        assertThat(SmtpEmailSender.malformed(new org.springframework.mail.MailPreparationException("bad"))).isTrue();
        assertThat(SmtpEmailSender.malformed(new RuntimeException(new jakarta.mail.internet.AddressException("bad")))).isTrue();
        assertThat(SmtpEmailSender.malformed(new MailSendException("timeout"))).isFalse();
    }
}
