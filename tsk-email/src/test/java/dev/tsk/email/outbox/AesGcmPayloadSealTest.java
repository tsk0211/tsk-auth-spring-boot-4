package dev.tsk.email.outbox;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesGcmPayloadSealTest {

    private static String newKey() {
        byte[] k = new byte[32];
        new SecureRandom().nextBytes(k);
        return Base64.getEncoder().encodeToString(k);
    }

    private final String key = newKey();
    private final AesGcmPayloadSeal seal = new AesGcmPayloadSeal(key, List.of());

    @Test
    void theStoreNeverSeesTheText() {
        String stored = seal.seal("id-1", "{\"text\":\"code 123456\"}");
        assertThat(stored).startsWith("tsk1:").doesNotContain("123456");
        assertThat(seal.open("id-1", stored)).isEqualTo("{\"text\":\"code 123456\"}");
    }

    @Test
    void sealingTheSameTextTwiceGivesDifferentResults() {
        assertThat(seal.seal("id-1", "x")).isNotEqualTo(seal.seal("id-1", "x"));
    }

    @Test
    void aPayloadMovedToAnotherEntryDoesNotOpen() {
        String stored = seal.seal("id-1", "secret");
        assertThatThrownBy(() -> seal.open("id-2", stored)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aChangedPayloadDoesNotOpen() {
        String stored = seal.seal("id-1", "secret");
        int sep = stored.lastIndexOf(':');
        byte[] raw = Base64.getDecoder().decode(stored.substring(sep + 1));
        raw[raw.length - 1] ^= 1;
        String tampered = stored.substring(0, sep + 1) + Base64.getEncoder().encodeToString(raw);
        assertThatThrownBy(() -> seal.open("id-1", tampered)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void anUnencryptedPayloadIsRefused() {
        assertThatThrownBy(() -> seal.open("id-1", "{\"v\":1}")).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not encrypted");
    }

    @Test
    void afterRotationOldPayloadsStillOpenAndNewOnesUseTheNewKey() {
        String old = seal.seal("id-1", "before");
        AesGcmPayloadSeal rotated = new AesGcmPayloadSeal(newKey(), List.of(key));
        assertThat(rotated.open("id-1", old)).isEqualTo("before");

        String fresh = rotated.seal("id-2", "after");
        assertThatThrownBy(() -> seal.open("id-2", fresh)).hasMessageContaining("unknown key");
    }

    @Test
    void aKeyOfTheWrongSizeIsRejectedAtStartup() {
        assertThatThrownBy(() -> new AesGcmPayloadSeal("c2hvcnQ=", List.of())).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 random bytes");
        assertThatThrownBy(() -> new AesGcmPayloadSeal("not base64 !!", List.of())).isInstanceOf(IllegalStateException.class);
    }
}
