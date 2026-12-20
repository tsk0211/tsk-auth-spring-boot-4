package dev.tsk.email.template;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks a template (typically a draft someone is about to publish) against its {@link TemplateSchema}.
 * Returns a list of problems in plain words; an empty list means the template is acceptable. Problems
 * name placeholders, never values.
 */
public final class TemplateValidator {

    public static final int MAX_SUBJECT = 200;
    public static final int MAX_HTML = 200_000;
    public static final int MAX_TEXT = 100_000;

    private static final Pattern UNSAFE_HTML = Pattern.compile(
            "(?i)<\\s*(script|iframe|object|embed|form)\\b|javascript:|\\son[a-z]+\\s*=");

    private TemplateValidator() {}

    public static List<String> validate(EmailTemplate template, TemplateSchema schema) {
        List<String> problems = new ArrayList<>();
        if (template.subject().length() > MAX_SUBJECT) problems.add("Subject is longer than " + MAX_SUBJECT + " characters");
        if (template.subject().chars().anyMatch(c -> c == '\r' || c == '\n')) problems.add("Subject must be a single line");
        checkPart("Subject", template.subject(), schema, false, problems);
        if (template.html() != null) {
            if (template.html().length() > MAX_HTML) problems.add("HTML body is longer than " + MAX_HTML + " characters");
            if (UNSAFE_HTML.matcher(template.html()).find()) problems.add("HTML body contains disallowed content (script, iframe, form, event handlers or javascript: links)");
            checkPart("HTML body", template.html(), schema, true, problems);
        }
        if (template.text() != null) {
            if (template.text().length() > MAX_TEXT) problems.add("Text body is longer than " + MAX_TEXT + " characters");
            checkPart("Text body", template.text(), schema, true, problems);
        }
        return problems;
    }

    private static void checkPart(String part, String content, TemplateSchema schema, boolean isBody, List<String> problems) {
        // Balanced, non-nested {{#if}} blocks.
        int opens = count(Placeholders.IF_OPEN, content);
        int closes = count(Placeholders.IF_CLOSE, content);
        int blocks = count(Placeholders.BLOCK, content);
        if (opens != closes) problems.add(part + " has an unbalanced {{#if}} / {{/if}}");
        else if (blocks != opens) problems.add(part + " nests {{#if}} blocks, which is not supported");

        // Anything left after removing valid placeholders that still looks like one is malformed.
        String leftover = Placeholders.VAR.matcher(Placeholders.IF_CLOSE.matcher(Placeholders.IF_OPEN.matcher(content).replaceAll("")).replaceAll("")).replaceAll("");
        if (leftover.contains("{{") || leftover.contains("}}") || content.contains("{{{") || content.contains("}}}")) {
            problems.add(part + " has a malformed {{placeholder}} (triple braces are not supported: every value is escaped)");
        }

        Set<String> used = new HashSet<>();
        Set<String> referenced = new HashSet<>();
        collect(Placeholders.VAR, content, used, referenced);
        collect(Placeholders.IF_OPEN, content, used, null);

        if (schema == null) return;
        for (String path : used) {
            if (!schema.allows(path)) problems.add(part + " uses an unknown placeholder {{" + path + "}}");
        }
        if (isBody) {
            for (List<String> group : schema.requiredAnyOf()) {
                if (group.stream().noneMatch(referenced::contains)) {
                    problems.add(part + " must contain " + (group.size() == 1
                            ? "{{" + group.get(0) + "}}"
                            : "at least one of " + group.stream().map(p -> "{{" + p + "}}").toList()));
                }
            }
        }
    }

    private static int count(Pattern p, String s) {
        Matcher m = p.matcher(s);
        int n = 0;
        while (m.find()) n++;
        return n;
    }

    private static void collect(Pattern p, String s, Set<String> all, Set<String> into) {
        Matcher m = p.matcher(s);
        while (m.find()) {
            all.add(m.group(1));
            if (into != null) into.add(m.group(1));
        }
    }
}
