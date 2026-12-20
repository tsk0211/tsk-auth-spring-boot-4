package dev.tsk.email.template;

import java.util.regex.Pattern;

/**
 * An editable message: a subject plus an HTML body and/or a plain-text body, written with
 * {@code {{path.to.value}}} placeholders. {@code key} names the message (for example {@code VERIFY_EMAIL}).
 * Headers and footers are NOT part of a template: the {@link EmailLayout} adds them.
 */
public record EmailTemplate(String key, String subject, String html, String text) {

    private static final Pattern KEY_PATTERN = Pattern.compile("[A-Za-z0-9_.-]{1,100}");

    public EmailTemplate {
        if (key == null || !KEY_PATTERN.matcher(key).matches()) throw new IllegalArgumentException("template key is not allowed");
        if (subject == null || subject.isBlank()) throw new IllegalArgumentException("template subject must not be blank");
        if ((html == null || html.isBlank()) && (text == null || text.isBlank())) {
            throw new IllegalArgumentException("a template needs an HTML or text body");
        }
        if (html != null && html.isBlank()) html = null;
        if (text != null && text.isBlank()) text = null;
    }

    public static boolean isValidKey(String key) {
        return key != null && KEY_PATTERN.matcher(key).matches();
    }
}
