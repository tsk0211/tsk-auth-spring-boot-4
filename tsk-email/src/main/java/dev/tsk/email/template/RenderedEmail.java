package dev.tsk.email.template;

/** Subject plus an HTML body and its plain-text alternative. */
public record RenderedEmail(String subject, String html, String text) {

    /** Never prints the bodies: they can contain links and codes. */
    @Override
    public String toString() {
        return "RenderedEmail[subject=" + subject + "]";
    }
}
