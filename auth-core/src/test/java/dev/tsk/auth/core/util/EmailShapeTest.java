package dev.tsk.auth.core.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class EmailShapeTest {

    @ParameterizedTest
    @ValueSource(strings = {"a@b.c", "jane.doe@example.com", "x+tag@mail.example.org"})
    void simpleAcceptsPlainAddresses(String address) {
        assertThat(EmailShape.isSimple(address)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "plain", "@example.com", "a@@example.com", "a@b@example.com", "a@example",
            "a@.com", "a@example.", "a b@example.com", "a@exa\tmple.com", "<a>@example.com", "a;b@example.com",
            "a\"b@example.com", "a@exam,ple.com"})
    void simpleRejectsMalformedAddresses(String address) {
        assertThat(EmailShape.isSimple(address)).isFalse();
    }

    @Test
    void simpleRejectsNullAndOverlongAddresses() {
        assertThat(EmailShape.isSimple(null)).isFalse();
        assertThat(EmailShape.isSimple("a".repeat(EmailShape.MAX_LENGTH) + "@b.c")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"a@b.c", "jane@mail.example.org", "\"odd\"@example.com"})
    void dottedDomainAcceptsTwoOrMoreLabels(String address) {
        assertThat(EmailShape.hasDottedDomain(address)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "plain", "@b.c", "a@b@c.d", "a@localhost", "a@.com", "a@example.", "a@ex..com",
            "a b@example.com", "a@example.com\n"})
    void dottedDomainRejectsOtherShapes(String address) {
        assertThat(EmailShape.hasDottedDomain(address)).isFalse();
    }

    @Test
    void dottedDomainRejectsNullAndOverlongAddresses() {
        assertThat(EmailShape.hasDottedDomain(null)).isFalse();
        assertThat(EmailShape.hasDottedDomain("a".repeat(EmailShape.MAX_LENGTH) + "@b.c")).isFalse();
    }

    @Test
    void asciiSpaceCoversTheRegexWhitespaceSet() {
        for (char c : new char[] {' ', '\t', '\n', 0x0B, '\f', '\r'}) {
            assertThat(EmailShape.isAsciiSpace(c)).isTrue();
        }
        assertThat(EmailShape.isAsciiSpace('a')).isFalse();
        assertThat(EmailShape.isAsciiSpace(' ')).isFalse();
    }
}
