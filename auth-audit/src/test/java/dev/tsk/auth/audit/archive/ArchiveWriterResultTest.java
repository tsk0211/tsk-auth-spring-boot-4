package dev.tsk.auth.audit.archive;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ArchiveWriterResultTest {

    private static ArchiveManifest manifest() {
        return new ArchiveManifest(1, "2026-01", 3, "a", "b", "p", "q", null, "k", "e", "RS256", "c");
    }

    private static ArchiveWriter.Result result(byte[] sig, long size) {
        return new ArchiveWriter.Result(manifest(), new byte[] {1, 2}, sig, "m", "f", size);
    }

    @Test
    void comparesArraysByContent() {
        ArchiveWriter.Result r = result(new byte[] {9}, 10);
        ArchiveWriter.Result same = result(new byte[] {9}, 10);
        assertThat(r).isEqualTo(same).hasSameHashCodeAs(same);
        assertSelfAndForeign(r);
        assertThat(r).isNotEqualTo(result(new byte[] {8}, 10))
                .isNotEqualTo(result(new byte[] {9}, 11));
    }

    @Test
    void toStringLeavesTheRawBytesOut() {
        assertThat(result(new byte[] {9}, 10).toString())
                .contains("manifestSha256=m", "fileSha256=f", "fileBytes=10")
                .doesNotContain("signature=", "manifestBytes");
    }

    private static void assertSelfAndForeign(Object part) {
        Object self = part;
        assertThat(part.equals(self)).isTrue();
        assertThat(part.equals(new Object())).isFalse();
    }
}
