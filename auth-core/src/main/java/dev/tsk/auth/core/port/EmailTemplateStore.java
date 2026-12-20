package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.EmailTemplateRecord;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Port for editable email templates (draft, publish, history). Implemented by auth-adapter-jpa and
 * auth-adapter-mongo. Which templates exist and what they may contain is decided by the email module;
 * this port only stores versions.
 */
public interface EmailTemplateStore {

    /** The live version of a template, if one has been published. */
    Optional<EmailTemplateRecord> findPublished(String key);

    /** The work-in-progress version, if there is one. */
    Optional<EmailTemplateRecord> findDraft(String key);

    Optional<EmailTemplateRecord> findVersion(String key, int version);

    /** Every stored version of the template, newest first. */
    List<EmailTemplateRecord> findAllVersions(String key);

    /**
     * Creates the draft, or replaces the content of the existing one (a template has a single draft). The
     * store assigns the version number (one above the highest existing) when it creates it.
     */
    EmailTemplateRecord saveDraft(String key, String subject, String html, String text, String actor, Instant at);

    /**
     * Makes {@code version} (a draft, or an archived version for a rollback) the live one; the previously
     * published version becomes ARCHIVED. @return the published record, empty if that version does not exist.
     */
    Optional<EmailTemplateRecord> publish(String key, int version, String actor, Instant at);

    /** Archives the live version so the built-in default applies again. @return true if something was live. */
    boolean unpublish(String key);

    /** @return true if a draft existed and was removed. */
    boolean deleteDraft(String key);
}
