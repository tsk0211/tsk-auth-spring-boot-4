package dev.tsk.email.template;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Reads {@code <base>/<KEY>.subject.txt}, {@code <KEY>.html} and {@code <KEY>.txt} from the classpath
 * (default base {@code tsk-email/templates}). These are the built-in defaults: they always exist, so a
 * message never ends up without a template.
 */
public class ClasspathTemplateSource implements TemplateSource {

    private final String base;
    private final ClassLoader classLoader;

    public ClasspathTemplateSource() {
        this("tsk-email/templates", Thread.currentThread().getContextClassLoader());
    }

    public ClasspathTemplateSource(String base, ClassLoader classLoader) {
        this.base = trimSlashes(base);
        this.classLoader = classLoader != null ? classLoader : ClasspathTemplateSource.class.getClassLoader();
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
        try (InputStream in = classLoader.getResourceAsStream(base + "/" + name)) {
            return in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    /** Drops leading and trailing {@code /}; a loop, so it runs in linear time. */
    private static String trimSlashes(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && s.charAt(start) == '/') start++;
        while (end > start && s.charAt(end - 1) == '/') end--;
        return s.substring(start, end);
    }
}
