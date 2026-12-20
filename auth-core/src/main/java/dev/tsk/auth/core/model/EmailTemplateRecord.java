package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * One saved version of an editable email template. A key has at most one {@link Status#DRAFT} and at most
 * one {@link Status#PUBLISHED} version; older published versions become {@link Status#ARCHIVED} and can be
 * published again, which is how a rollback works. Built-in defaults are not stored: with nothing published
 * the application falls back to the classpath templates.
 *
 * Plain POJO, like every other model in this package.
 */
public class EmailTemplateRecord {

    public enum Status { DRAFT, PUBLISHED, ARCHIVED }

    private String key;
    private int version;
    private Status status;
    private String subject;
    private String html;
    private String text;
    private String updatedBy;
    private Instant updatedAt;
    private String publishedBy;
    private Instant publishedAt;

    public EmailTemplateRecord() {}

    public String getKey() { return key; }
    public void setKey(String key) { this.key = key; }

    public int getVersion() { return version; }
    public void setVersion(int version) { this.version = version; }

    public Status getStatus() { return status; }
    public void setStatus(Status status) { this.status = status; }

    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }

    public String getHtml() { return html; }
    public void setHtml(String html) { this.html = html; }

    public String getText() { return text; }
    public void setText(String text) { this.text = text; }

    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    public String getPublishedBy() { return publishedBy; }
    public void setPublishedBy(String publishedBy) { this.publishedBy = publishedBy; }

    public Instant getPublishedAt() { return publishedAt; }
    public void setPublishedAt(Instant publishedAt) { this.publishedAt = publishedAt; }
}
