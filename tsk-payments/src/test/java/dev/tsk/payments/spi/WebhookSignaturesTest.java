package dev.tsk.payments.spi;

import dev.tsk.payments.spi.http.WebhookSignatures;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookSignaturesTest {

    @Test
    void knownVector() {
        // RFC 4231 test case 2
        assertThat(WebhookSignatures.hmacSha256Hex("Jefe", "what do ya want for nothing?"))
                .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    @Test
    void comparisonIgnoresCaseAndRejectsMissing() {
        String sig = WebhookSignatures.hmacSha256Hex("k", "body");
        assertThat(WebhookSignatures.sameHex(sig, sig.toUpperCase())).isTrue();
        assertThat(WebhookSignatures.sameHex(sig, sig.substring(1))).isFalse();
        assertThat(WebhookSignatures.sameHex(sig, null)).isFalse();
    }
}
