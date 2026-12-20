package dev.tsk.email.sender;

import dev.tsk.email.autoconfigure.TskEmailProperties;
import dev.tsk.email.message.EmailMessage;
import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.javamail.JavaMailSender;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SenderIdentityEmailSenderTest {

    private final List<EmailMessage> sent = new ArrayList<>();
    private final EmailSender transport = new EmailSender() {
        @Override public void send(EmailMessage message) { sent.add(message); }
        @Override public String name() { return "recording"; }
    };

    private static TskEmailProperties.Identity identity(String address, String... types) {
        TskEmailProperties.Identity i = new TskEmailProperties.Identity();
        i.setAddress(address);
        i.setTypes(List.of(types));
        return i;
    }

    private EmailSender sender() {
        TskEmailProperties.Identity security = identity("security@app.test", "verify_email", " PASSWORD_RESET ");
        security.setFromName("App Security");
        security.setReplyTo("support@app.test");
        return SenderIdentityEmailSender.wrap(transport, Map.of("security", security));
    }

    private static EmailMessage.Builder message(String type) {
        return EmailMessage.builder().type(type).to("a@example.com").subject("s").text("t");
    }

    @Test
    void aListedTypeGetsTheIdentityAndKeepsEverythingElse() {
        sender().send(message("VERIFY_EMAIL").cc("c@example.com").header("X-Test", "1").build());

        EmailMessage m = sent.get(0);
        assertThat(m.from()).isEqualTo("security@app.test");
        assertThat(m.fromName()).isEqualTo("App Security");
        assertThat(m.replyTo()).isEqualTo("support@app.test");
        assertThat(m.type()).isEqualTo("VERIFY_EMAIL");
        assertThat(m.to()).containsExactly("a@example.com");
        assertThat(m.cc()).containsExactly("c@example.com");
        assertThat(m.headers()).containsEntry("X-Test", "1");
        assertThat(m.text()).isEqualTo("t");
    }

    @Test
    void unlistedAndUntypedMessagesPassThroughUnchanged() {
        EmailMessage unlisted = message("USER_CREATED").build();
        EmailMessage untyped = message(null).build();
        sender().send(unlisted);
        sender().send(untyped);

        assertThat(sent).containsExactly(unlisted, untyped);
    }

    @Test
    void aSenderOrReplyToAlreadyOnTheMessageWins() {
        sender().send(message("VERIFY_EMAIL").from("other@app.test", null).build());
        sender().send(message("PASSWORD_RESET").replyTo("me@app.test").build());

        assertThat(sent.get(0).from()).isEqualTo("other@app.test");
        assertThat(sent.get(1).from()).isEqualTo("security@app.test");
        assertThat(sent.get(1).replyTo()).isEqualTo("me@app.test");
    }

    @Test
    void noIdentitiesMeansNoWrapper() {
        assertThat(SenderIdentityEmailSender.wrap(transport, Map.of())).isSameAs(transport);
        assertThat(sender().name()).isEqualTo("recording");
    }

    @Test
    void badSettingsStopStartup() {
        assertThatThrownBy(() -> SenderIdentityEmailSender.wrap(transport, Map.of("x", identity("nope", "OTP"))))
                .hasMessageContaining("tsk.email.identities.x.address");
        assertThatThrownBy(() -> SenderIdentityEmailSender.wrap(transport, Map.of("x", identity("a@app.test"))))
                .hasMessageContaining("types is empty");
        Map<String, TskEmailProperties.Identity> twice = new LinkedHashMap<>();
        twice.put("a", identity("a@app.test", "OTP"));
        twice.put("b", identity("b@app.test", "otp"));
        assertThatThrownBy(() -> SenderIdentityEmailSender.wrap(transport, twice)).hasMessageContaining("already listed");
    }

    @Test
    void theSmtpTransportUsesTheMessagesSenderOverItsOwn() throws Exception {
        JavaMailSender mail = mock(JavaMailSender.class);
        when(mail.createMimeMessage()).thenAnswer(i -> new MimeMessage(Session.getInstance(new Properties())));
        new SmtpEmailSender(mail, "noreply@app.test", "My App")
                .send(message("OTP").from("security@app.test", "App Security").build());

        ArgumentCaptor<MimeMessage> mime = ArgumentCaptor.forClass(MimeMessage.class);
        verify(mail).send(mime.capture());
        InternetAddress from = (InternetAddress) mime.getValue().getFrom()[0];
        assertThat(from.getAddress()).isEqualTo("security@app.test");
        assertThat(from.getPersonal()).isEqualTo("App Security");
    }
}
