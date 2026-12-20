package dev.tsk.auth.mailer;

import dev.tsk.email.template.EmailRenderer;
import dev.tsk.email.template.LayoutExtras;
import dev.tsk.email.template.RenderedEmail;
import dev.tsk.email.template.TemplateRenderException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * Renders a message from the live templates and, if an edited template cannot be rendered (an editor's
 * mistake that slipped past validation, or a field that stopped existing), falls back to the built-in one.
 * A broken edit therefore degrades to the default wording instead of silently dropping the email.
 */
public class MailRenderer {

    private static final Logger log = LoggerFactory.getLogger(MailRenderer.class);

    private final EmailRenderer live;
    private final EmailRenderer builtIn;

    /** @param builtIn renderer over the built-in sources only (no editable store); may equal {@code live} */
    public MailRenderer(EmailRenderer live, EmailRenderer builtIn) {
        this.live = live;
        this.builtIn = builtIn;
    }

    public boolean hasTemplate(String key) {
        return live.hasTemplate(key);
    }

    public RenderedEmail render(String key, Map<String, Object> context, LayoutExtras extras) {
        try {
            return live.render(key, context, extras);
        } catch (TemplateRenderException e) {
            if (builtIn == live) throw e;
            log.warn("[tsk-auth/mailer] Template '{}' could not be rendered ({}); using the built-in version.", key, e.getMessage());
            return builtIn.render(key, context, extras);
        }
    }

    /** The live renderer, for previews of drafts. */
    public EmailRenderer live() {
        return live;
    }
}
