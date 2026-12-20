package dev.tsk.email.template;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * Reads the same three files per template ({@code KEY.subject.txt}, {@code KEY.html}, {@code KEY.txt})
 * from a folder outside the application, so operators can change wording without a rebuild. Files are
 * read on every call (no cache), so an edit is live at the next send.
 */
public class FileTemplateSource implements TemplateSource {

    private final Path dir;

    public FileTemplateSource(Path dir) {
        this.dir = dir.toAbsolutePath().normalize();
    }

    @Override
    public Optional<EmailTemplate> find(String key) {
        if (!EmailTemplate.isValidKey(key)) return Optional.empty();
        String subject = read(key + ".subject.txt");
        if (subject == null) return Optional.empty();
        String html = read(key + ".html");
        String text = read(key + ".txt");
        if (html == null && text == null) return Optional.empty();
        return Optional.of(new EmailTemplate(key, subject.strip(), html, text));
    }

    private String read(String name) {
        Path file = dir.resolve(name).normalize();
        if (!file.startsWith(dir) || !Files.isRegularFile(file)) return null;
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }
}
