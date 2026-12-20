package dev.tsk.email.support;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailAddressesTest {

    @Test
    void normalizesDomainOnly() {
        assertThat(EmailAddresses.normalize("  Alice@EXAMPLE.Com ")).isEqualTo("Alice@example.com");
    }

    @Test
    void validatesShape() {
        assertThat(EmailAddresses.isValid("a@b.co")).isTrue();
        assertThat(EmailAddresses.isValid("a@b")).isFalse();
        assertThat(EmailAddresses.isValid("a b@c.com")).isFalse();
        assertThat(EmailAddresses.isValid("a@b.com,c@d.com")).isFalse();
        assertThat(EmailAddresses.isValid("<a@b.com>")).isFalse();
        assertThat(EmailAddresses.isValid(null)).isFalse();
    }

    @Test
    void rejectsHeaderInjectionWithoutEchoingTheValue() {
        assertThatThrownBy(() -> EmailAddresses.requireValid("a@b.com\r\nBcc: evil@x.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageNotContaining("evil");
        assertThatThrownBy(() -> EmailAddresses.rejectLineBreaks("subject", "Hi\nBcc: x@y.com"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void invalidAddressMessageDoesNotEchoAddress() {
        assertThatThrownBy(() -> EmailAddresses.requireValid("secret-not-an-address"))
                .hasMessageNotContaining("secret");
    }

    @Test
    void stripsLineBreaks() {
        assertThat(EmailAddresses.stripLineBreaks("Hi\r\nBcc: x")).isEqualTo("Hi Bcc: x");
    }

    @Test
    void masks() {
        assertThat(EmailAddresses.mask("alice@example.com")).isEqualTo("a***@example.com");
        assertThat(EmailAddresses.mask("nonsense")).isEqualTo("***");
        assertThat(EmailAddresses.mask(null)).isEqualTo("***");
    }
}
