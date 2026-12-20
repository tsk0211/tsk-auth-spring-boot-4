package dev.tsk.email.template;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Template + context + fixed layout = a message ready to send. This is the one entry point
 * applications use: {@code renderer.render("VERIFY_EMAIL", context, extras)}.
 *
 * If a {@link TemplateSchema} is registered for the key, rendering enforces it: only declared
 * placeholders resolve, required values must be present, and URL values must be http(s) links.
 * A failure throws {@link TemplateRenderException} naming the template or placeholder, never a value.
 */
public class EmailRenderer {

    private final TemplateSource source;
    private final EmailLayout layout;
    private final TemplateSchemaRegistry schemas;

    public EmailRenderer(TemplateSource source, EmailLayout layout, TemplateSchemaRegistry schemas) {
        this.source = source;
        this.layout = layout;
        this.schemas = schemas;
    }

    /** True if some source can supply a template for this key. */
    public boolean hasTemplate(String key) {
        return source.find(key).isPresent();
    }

    public RenderedEmail render(String key, Map<String, Object> context) {
        return render(key, context, LayoutExtras.NONE);
    }

    public RenderedEmail render(String key, Map<String, Object> context, LayoutExtras extras) {
        EmailTemplate template = source.find(key)
                .orElseThrow(() -> new TemplateRenderException("No template found for '" + key + "'"));
        return render(template, context, extras);
    }

    /** Renders a given template (for example an unpublished draft being previewed). */
    public RenderedEmail render(EmailTemplate template, Map<String, Object> context, LayoutExtras extras) {
        TemplateSchema schema = schemas == null ? null : schemas.find(template.key()).orElse(null);
        if (schema != null) {
            for (TemplateSchema.Field f : schema.fields()) {
                if (f.required() && !TemplateEngine.truthy(TemplateEngine.resolve(context, f.path()))) {
                    throw new TemplateRenderException("Template '" + template.key() + "' needs a value for '" + f.path() + "'");
                }
            }
        }
        String subject = TemplateEngine.render(template.subject(), context, schema, TemplateEngine.Mode.SUBJECT);
        String bodyHtml = template.html() == null ? null
                : TemplateEngine.render(template.html(), context, schema, TemplateEngine.Mode.HTML);
        String bodyText = template.text() != null
                ? TemplateEngine.render(template.text(), context, schema, TemplateEngine.Mode.TEXT)
                : htmlToText(bodyHtml);
        String html = bodyHtml == null ? null : layout.wrapHtml(bodyHtml, extras);
        String text = layout.wrapText(bodyText, extras);
        if (subject.isBlank()) throw new TemplateRenderException("Template '" + template.key() + "' rendered an empty subject");
        return new RenderedEmail(subject, html, text);
    }

    // Runs only on template HTML written by the app's developers or admins, never on request input.
    @SuppressWarnings("java:S8786")
    private static final Pattern LINK = Pattern.compile("(?is)<a\\s[^>]*href=\"([^\"]*)\"[^>]*>(.*?)</a>");
    private static final Pattern BREAKS = Pattern.compile("(?i)<br\\s*/?>");
    private static final Pattern BLOCK_END = Pattern.compile("(?i)</(p|div|tr|h[1-6]|li)>");
    private static final Pattern STYLE = Pattern.compile("(?is)<style.*?</style>");
    private static final Pattern TAGS = Pattern.compile("<[^>]+>");

    /** A readable plain-text alternative derived from HTML, used when a template has no text part. */
    static String htmlToText(String html) {
        String s = STYLE.matcher(html).replaceAll("");
        s = LINK.matcher(s).replaceAll("$2 ($1)");
        s = BREAKS.matcher(s).replaceAll("\n");
        s = BLOCK_END.matcher(s).replaceAll("\n");
        s = TAGS.matcher(s).replaceAll("");
        s = s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
        return stripSpaceBeforeNewlines(s).replaceAll("\\n{3,}", "\n\n").strip();
    }

    /** Removes spaces and tabs that end a line. A loop rather than a regex, so it runs in linear time. */
    private static String stripSpaceBeforeNewlines(String s) {
        StringBuilder out = new StringBuilder(s.length());
        int runStart = -1;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t') {
                if (runStart < 0) runStart = out.length();
                out.append(c);
            } else {
                if (c == '\n' && runStart >= 0) out.setLength(runStart);
                runStart = -1;
                out.append(c);
            }
        }
        return out.toString();
    }
}
