package dev.tsk.email.template;

/**
 * Extra fixed footer content a caller adds around an editable body: for example an unsubscribe line.
 * Supplied by application code, never by a template editor, so {@code footerHtml} is trusted HTML:
 * escape any dynamic part before building it.
 */
public record LayoutExtras(String footerHtml, String footerText) {

    public static final LayoutExtras NONE = new LayoutExtras(null, null);
}
