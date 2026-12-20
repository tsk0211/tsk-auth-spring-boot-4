package dev.tsk.email.template;

/** A template could not be rendered. The message names the template or placeholder path, never a value. */
public class TemplateRenderException extends RuntimeException {
    public TemplateRenderException(String message) {
        super(message);
    }
}
