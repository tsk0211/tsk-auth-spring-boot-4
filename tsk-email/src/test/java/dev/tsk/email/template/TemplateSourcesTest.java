package dev.tsk.email.template;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class TemplateSourcesTest {

    @Test
    void classpathSourceReadsAllThreeParts() {
        EmailTemplate t = new ClasspathTemplateSource().find("GREETING").orElseThrow();
        assertThat(t.subject()).isEqualTo("Welcome {{user.name}}");
        assertThat(t.html()).contains("Hello {{user.name}}");
        assertThat(t.text()).contains("Open: {{link}}");
    }

    @Test
    void unknownAndUnsafeKeysAreEmpty() {
        ClasspathTemplateSource cp = new ClasspathTemplateSource();
        assertThat(cp.find("NOPE")).isEmpty();
        assertThat(cp.find("../GREETING")).isEmpty();
        assertThat(cp.find(null)).isEmpty();
    }

    @Test
    void fileSourceReadsFromFolderAndCannotEscapeIt(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("HELLO.subject.txt"), "Hello\n");
        Files.writeString(dir.resolve("HELLO.txt"), "Body {{x}}");
        Files.writeString(dir.getParent().resolve("OUTSIDE.subject.txt"), "x");
        Files.writeString(dir.getParent().resolve("OUTSIDE.txt"), "x");
        FileTemplateSource src = new FileTemplateSource(dir);
        EmailTemplate t = src.find("HELLO").orElseThrow();
        assertThat(t.subject()).isEqualTo("Hello");
        assertThat(t.html()).isNull();
        assertThat(src.find("../OUTSIDE")).isEmpty();
        assertThat(src.find("MISSING")).isEmpty();
    }

    @Test
    void fileEditsAreLiveWithoutRestart(@TempDir Path dir) throws Exception {
        FileTemplateSource src = new FileTemplateSource(dir);
        assertThat(src.find("A")).isEmpty();
        Files.writeString(dir.resolve("A.subject.txt"), "s");
        Files.writeString(dir.resolve("A.txt"), "v1");
        assertThat(src.find("A").orElseThrow().text()).isEqualTo("v1");
        Files.writeString(dir.resolve("A.txt"), "v2");
        assertThat(src.find("A").orElseThrow().text()).isEqualTo("v2");
    }

    @Test
    void chainedSourceHonoursOrder(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("GREETING.subject.txt"), "Override");
        Files.writeString(dir.resolve("GREETING.txt"), "Overridden");
        ChainedTemplateSource chain = new ChainedTemplateSource(List.of(new FileTemplateSource(dir), new ClasspathTemplateSource()));
        assertThat(chain.find("GREETING").orElseThrow().subject()).isEqualTo("Override");
        ChainedTemplateSource reversed = new ChainedTemplateSource(List.of(new ClasspathTemplateSource(), new FileTemplateSource(dir)));
        assertThat(reversed.find("GREETING").orElseThrow().subject()).isEqualTo("Welcome {{user.name}}");
    }
}
