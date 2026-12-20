package dev.tsk.email.template;

/**
 * The fixed frame around every message: header, footer and styling. Editors change only the body; the
 * layout is code, so required footer content (support link, unsubscribe line) cannot be edited away.
 * Provide your own {@code @Bean} of this type to restyle every message.
 */
public interface EmailLayout {

    String wrapHtml(String bodyHtml, LayoutExtras extras);

    String wrapText(String bodyText, LayoutExtras extras);
}
