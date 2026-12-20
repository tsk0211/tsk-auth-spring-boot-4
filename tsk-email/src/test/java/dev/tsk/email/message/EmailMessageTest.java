package dev.tsk.email.message;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailMessageTest {

    private static EmailMessage.Builder base() {
        return EmailMessage.builder().to("a@b.com").subject("Hi").text("body");
    }

    @Test
    void buildsAndNormalizes() {
        EmailMessage m = base().to("C@EXAMPLE.COM").cc("d@e.com").replyTo("r@e.com")
                .header("List-Unsubscribe", "<https://x.test/u>").build();
        assertThat(m.to()).containsExactly("a@b.com", "C@example.com");
        assertThat(m.headers()).containsEntry("List-Unsubscribe", "<https://x.test/u>");
        assertThat(m.primaryRecipient()).isEqualTo("a@b.com");
    }

    @Test
    void rejectsSubjectInjection() {
        assertThatThrownBy(() -> base().subject("Hi\r\nBcc: evil@x.com").build()).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsHeaderValueInjectionAndBadNames() {
        assertThatThrownBy(() -> base().header("X-Test", "a\r\nBcc: evil@x.com").build()).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> base().header("X Test", "a").build()).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> base().header("X-Test\r\nBcc", "a").build()).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsOverridingReservedHeaders() {
        for (String h : new String[]{"From", "to", "BCC", "Subject", "Content-Type", "Message-ID"}) {
            assertThatThrownBy(() -> base().header(h, "x").build()).as(h).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void needsRecipientAndBody() {
        assertThatThrownBy(() -> EmailMessage.builder().subject("s").text("t").build()).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EmailMessage.builder().to("a@b.com").subject("s").build()).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EmailMessage.builder().to("a@b.com").subject(" ").text("t").build()).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void capsRecipients() {
        EmailMessage.Builder b = base();
        for (int i = 0; i < EmailMessage.MAX_RECIPIENTS; i++) b.bcc("u" + i + "@x.com");
        assertThatThrownBy(b::build).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void attachmentNamesCannotCarryPaths() {
        assertThatThrownBy(() -> new Attachment("../etc/passwd", "text/plain", new byte[]{1})).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Attachment("a\r\nb.txt", "text/plain", new byte[]{1})).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new InlineImage("logo", "text/html", new byte[]{1})).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new InlineImage("a b", "image/png", new byte[]{1})).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void capsAttachmentSize() {
        byte[] big = new byte[EmailMessage.MAX_ATTACHMENT_BYTES_TOTAL + 1];
        assertThatThrownBy(() -> base().attachment(new Attachment("a.bin", null, big)).build()).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void toStringHidesBodyAndMasksRecipient() {
        EmailMessage m = EmailMessage.of("alice@example.com", "Verify", "<a href='https://x.test/?t=SECRET'>go</a>", "code 123456");
        assertThat(m.toString()).contains("a***@example.com", "Verify").doesNotContain("SECRET").doesNotContain("123456").doesNotContain("alice");
    }
}
