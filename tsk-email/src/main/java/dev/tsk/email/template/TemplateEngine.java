package dev.tsk.email.template;

import dev.tsk.email.support.EmailAddresses;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;

/**
 * The renderer for {@code {{path.to.value}}} and {@code {{#if path}}...{{/if}}}. It is deliberately
 * not a programming language: no expressions, no method calls, no includes. A value is looked up by
 * path in the context, converted to text, and escaped for where it lands. Substituted values are never
 * scanned again, so a value containing {@code {{...}}} cannot trigger anything.
 */
public final class TemplateEngine {

    public enum Mode { HTML, TEXT, SUBJECT }

    private TemplateEngine() {}

    /**
     * @param schema if non-null, only its declared paths may be used and URL fields must hold http(s) links
     */
    public static String render(String template, Map<String, Object> context, TemplateSchema schema, Mode mode) {
        // 1. conditional blocks
        StringBuilder withoutBlocks = new StringBuilder();
        Matcher block = Placeholders.BLOCK.matcher(template);
        int last = 0;
        while (block.find()) {
            withoutBlocks.append(template, last, block.start());
            String path = block.group(1);
            checkAllowed(schema, path);
            if (truthy(resolve(context, path))) withoutBlocks.append(block.group(2));
            last = block.end();
        }
        withoutBlocks.append(template.substring(last));

        // 2. values
        StringBuilder out = new StringBuilder();
        Matcher var = Placeholders.VAR.matcher(withoutBlocks);
        last = 0;
        while (var.find()) {
            out.append(withoutBlocks, last, var.start());
            String path = var.group(1);
            checkAllowed(schema, path);
            Object value = resolve(context, path);
            String text = value == null ? "" : String.valueOf(value);
            if (schema != null && !text.isBlank()
                    && schema.field(path).map(f -> f.type() == TemplateSchema.Type.URL).orElse(false)
                    && !isHttpUrl(text)) {
                throw new TemplateRenderException("Value for placeholder '" + path + "' is not an http(s) link");
            }
            out.append(escape(text, mode));
            last = var.end();
        }
        out.append(withoutBlocks.substring(last));
        return out.toString();
    }

    /** Walks maps by key and lists by numeric index; anything else (or a missing step) is null. */
    public static Object resolve(Map<String, Object> context, String path) {
        Object current = context;
        for (String segment : path.split("\\.")) {
            if (current instanceof Map<?, ?> m) {
                current = m.get(segment);
            } else if (current instanceof List<?> l) {
                try {
                    int i = Integer.parseInt(segment);
                    current = i >= 0 && i < l.size() ? l.get(i) : null;
                } catch (NumberFormatException e) {
                    return null;
                }
            } else {
                return null;
            }
            if (current == null) return null;
        }
        return current;
    }

    static boolean truthy(Object v) {
        if (v == null) return false;
        String s = String.valueOf(v).trim();
        return !s.isEmpty() && !s.equalsIgnoreCase("false");
    }

    private static void checkAllowed(TemplateSchema schema, String path) {
        if (schema != null && !schema.allows(path)) {
            throw new TemplateRenderException("Template '" + schema.key() + "' uses an unknown placeholder '" + path + "'");
        }
    }

    private static String escape(String text, Mode mode) {
        return switch (mode) {
            case HTML -> escapeHtml(text);
            case TEXT -> text;
            case SUBJECT -> EmailAddresses.stripLineBreaks(text);
        };
    }

    public static String escapeHtml(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /** http or https, a host, and no whitespace or control characters. */
    public static boolean isHttpUrl(String s) {
        if (s == null || s.isBlank()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c) || Character.isISOControl(c)) return false;
        }
        try {
            URI u = new URI(s);
            String scheme = u.getScheme();
            return scheme != null && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https")) && u.getHost() != null;
        } catch (Exception e) {
            return false;
        }
    }
}
