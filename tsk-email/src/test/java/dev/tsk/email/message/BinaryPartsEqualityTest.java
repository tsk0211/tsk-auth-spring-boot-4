package dev.tsk.email.message;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** The byte-array parts compare by content, so two parts built from equal bytes are equal. */
class BinaryPartsEqualityTest {

    @Test
    void attachmentsCompareByContent() {
        Attachment a = new Attachment("a.txt", "text/plain", new byte[] {1, 2});
        Attachment same = new Attachment("a.txt", "text/plain", new byte[] {1, 2});
        assertThat(a).isEqualTo(same).hasSameHashCodeAs(same);
        assertSelfAndForeign(a);
        assertThat(a).isNotEqualTo(new Attachment("a.txt", "text/plain", new byte[] {1, 3}))
                .isNotEqualTo(new Attachment("b.txt", "text/plain", new byte[] {1, 2}))
                .isNotEqualTo(new Attachment("a.txt", "text/html", new byte[] {1, 2}));
    }

    @Test
    void inlineImagesCompareByContent() {
        InlineImage i = new InlineImage("logo", "image/png", new byte[] {7});
        InlineImage same = new InlineImage("logo", "image/png", new byte[] {7});
        assertThat(i).isEqualTo(same).hasSameHashCodeAs(same);
        assertSelfAndForeign(i);
        assertThat(i).isNotEqualTo(new InlineImage("logo", "image/png", new byte[] {8}))
                .isNotEqualTo(new InlineImage("logo2", "image/png", new byte[] {7}))
                .isNotEqualTo(new InlineImage("logo", "image/gif", new byte[] {7}));
    }

    private static void assertSelfAndForeign(Object part) {
        Object self = part;
        assertThat(part.equals(self)).isTrue();
        assertThat(part.equals(new Object())).isFalse();
    }
}
