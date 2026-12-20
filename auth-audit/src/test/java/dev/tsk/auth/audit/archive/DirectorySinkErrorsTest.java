package dev.tsk.auth.audit.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** A folder that cannot be made or written to is a clear error, never a silently missing archive. */
class DirectorySinkErrorsTest {

    @TempDir
    Path dir;

    @Test
    void aFolderThatCannotBeCreatedIsNamed() throws Exception {
        Path file = Files.writeString(dir.resolve("plain-file"), "x");
        assertThatThrownBy(() -> new DirectorySink(file.resolve("archive")))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("Cannot create the archive folder");
    }

    @Test
    void aSourceThatIsGoneIsNamedAndAMissingFileDoesNotExist() {
        DirectorySink sink = new DirectorySink(dir.resolve("archive"));
        assertThat(sink.kind()).isEqualTo("directory");
        assertThatThrownBy(() -> sink.store(dir.resolve("gone.bin"), "2026-01.tskaudit"))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("Could not store 2026-01.tskaudit");
        assertThat(sink.exists("2026-01.tskaudit", 10)).isFalse();
    }
}
