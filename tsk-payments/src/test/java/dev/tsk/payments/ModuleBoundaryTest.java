package dev.tsk.payments;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** tsk-payments stands alone: no class may import tsk-auth, and every class stays under 300 lines. */
class ModuleBoundaryTest {

    private static List<Path> sources() throws IOException {
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            return files.filter(p -> p.toString().endsWith(".java")).toList();
        }
    }

    @Test
    void noTskAuthImports() throws IOException {
        for (Path p : sources()) {
            assertThat(Files.readAllLines(p)).as(p.toString()).noneMatch(l -> l.startsWith("import dev.tsk.auth"));
        }
    }

    @Test
    void everyClassIsUnder300Lines() throws IOException {
        for (Path p : sources()) {
            assertThat(Files.readAllLines(p)).as(p.toString()).hasSizeLessThan(300);
        }
    }
}
