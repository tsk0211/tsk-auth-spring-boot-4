package dev.tsk.auth.mailer.template;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.AuthMailService;
import dev.tsk.auth.mailer.MailTemplates;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.template.Branding;
import dev.tsk.email.template.EmailTemplate;
import dev.tsk.email.template.LayoutExtras;
import dev.tsk.email.template.RenderedEmail;
import dev.tsk.email.template.TemplateRenderException;
import dev.tsk.email.template.TemplateSchema;
import dev.tsk.email.template.TemplateSchemaRegistry;
import dev.tsk.email.template.TemplateSource;
import dev.tsk.email.template.TemplateValidator;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Everything the OWNER can do to a message: see what it accepts, edit a draft, preview it, send a test, publish it,
 * roll back, or return to the built-in wording. The caller (the controller) has already checked that the actor is
 * the OWNER; this class enforces the content rules and writes the audit events.
 *
 * Drafts are validated when saved and again when published, against the message's {@link TemplateSchema}: only
 * declared fields, required content kept (the verification link, say), balanced blocks, no scripts, size limits.
 * The fixed header and footer are not part of a template, so no edit can remove them.
 */
public class EmailTemplateAdminService {

    public enum Status { OK, UNKNOWN_TEMPLATE, NOT_FOUND, INVALID, RATE_LIMITED }

    public record Result(Status status, EmailTemplateRecord record, List<String> problems) {
        public static Result ok(EmailTemplateRecord r) { return new Result(Status.OK, r, List.of()); }
        public static Result of(Status s) { return new Result(s, null, List.of()); }
    }

    public record Preview(Status status, RenderedEmail email, List<String> problems) {}

    private static final long TEST_SEND_GAP_MILLIS = 20_000;

    private final EmailTemplateStore store;
    private final TemplateSchemaRegistry schemas;
    private final TemplateSource builtIn;
    private final MailRendererAccess renderer;
    private final AuthMailService mail;
    private final EmailSender sender;
    private final Branding branding;
    private final UserStore userStore;
    private final AuthEventPublisher events;
    private final StoreTemplateSource liveSource;
    private final Clock clock;
    private final Map<String, Long> lastTestSend = new ConcurrentHashMap<>();

    /** Renders an arbitrary template with sample data; implemented by MailRenderer's live renderer. */
    public interface MailRendererAccess {
        RenderedEmail render(EmailTemplate template, Map<String, Object> context, LayoutExtras extras);
    }

    public EmailTemplateAdminService(EmailTemplateStore store, TemplateSchemaRegistry schemas, TemplateSource builtIn,
                                     MailRendererAccess renderer, AuthMailService mail, EmailSender sender, Branding branding,
                                     UserStore userStore, AuthEventPublisher events, StoreTemplateSource liveSource, Clock clock) {
        this.store = store;
        this.schemas = schemas;
        this.builtIn = builtIn;
        this.renderer = renderer;
        this.mail = mail;
        this.sender = sender;
        this.branding = branding;
        this.userStore = userStore;
        this.events = events;
        this.liveSource = liveSource;
        this.clock = clock;
    }

    // ── Reading ──────────────────────────────────────────────────────────────

    /** Every message and its field list: what the editor shows. */
    public List<TemplateSchema> schemas() {
        return schemas.all();
    }

    public List<Map<String, Object>> overview() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (TemplateSchema s : schemas.all()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("key", s.key());
            row.put("description", s.description());
            row.put("publishedVersion", store.findPublished(s.key()).map(EmailTemplateRecord::getVersion).orElse(null));
            row.put("draftVersion", store.findDraft(s.key()).map(EmailTemplateRecord::getVersion).orElse(null));
            row.put("hasBuiltIn", builtIn.find(s.key()).isPresent());
            out.add(row);
        }
        return out;
    }

    public Optional<Map<String, Object>> detail(String key) {
        Optional<TemplateSchema> schema = schemas.find(key);
        if (schema.isEmpty()) return Optional.empty();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schema", schema.get());
        out.put("builtIn", builtIn.find(key).map(t -> view(t.subject(), t.html(), t.text())).orElse(null));
        out.put("published", store.findPublished(key).map(this::view).orElse(null));
        out.put("draft", store.findDraft(key).map(this::view).orElse(null));
        out.put("versions", store.findAllVersions(key).stream().map(r -> {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("version", r.getVersion());
            v.put("status", r.getStatus());
            v.put("updatedAt", r.getUpdatedAt());
            v.put("updatedBy", r.getUpdatedBy());
            v.put("publishedAt", r.getPublishedAt());
            v.put("publishedBy", r.getPublishedBy());
            return v;
        }).toList());
        return Optional.of(out);
    }

    // ── Editing ──────────────────────────────────────────────────────────────

    public Result saveDraft(String key, String subject, String html, String text, String actor) {
        if (schemas.find(key).isEmpty()) return Result.of(Status.UNKNOWN_TEMPLATE);
        List<String> problems = validate(key, subject, html, text);
        if (!problems.isEmpty()) return new Result(Status.INVALID, null, problems);
        EmailTemplateRecord saved = store.saveDraft(key, subject, blankToNull(html), blankToNull(text), actor, clock.instant());
        publishEvent(EventType.EMAIL_TEMPLATE_UPDATED, actor, key, saved.getVersion(), "draft-saved");
        return Result.ok(saved);
    }

    public Result deleteDraft(String key, String actor) {
        if (schemas.find(key).isEmpty()) return Result.of(Status.UNKNOWN_TEMPLATE);
        return store.deleteDraft(key) ? Result.ok(null) : Result.of(Status.NOT_FOUND);
    }

    /**
     * Publishes a version. With {@code version} null, the current draft. Naming an older (archived) version is a
     * rollback. The content is validated again, because the schema may have changed since the draft was saved.
     */
    public Result publish(String key, Integer version, String actor) {
        if (schemas.find(key).isEmpty()) return Result.of(Status.UNKNOWN_TEMPLATE);
        Optional<EmailTemplateRecord> target = version == null ? store.findDraft(key) : store.findVersion(key, version);
        if (target.isEmpty()) return Result.of(Status.NOT_FOUND);
        EmailTemplateRecord t = target.get();
        List<String> problems = validate(key, t.getSubject(), t.getHtml(), t.getText());
        if (!problems.isEmpty()) return new Result(Status.INVALID, null, problems);
        boolean rollback = t.getStatus() == EmailTemplateRecord.Status.ARCHIVED;   // read before the store changes the row
        Optional<EmailTemplateRecord> published = store.publish(key, t.getVersion(), actor, clock.instant());
        if (published.isEmpty()) return Result.of(Status.NOT_FOUND);
        liveSource.invalidate(key);
        publishEvent(EventType.EMAIL_TEMPLATE_PUBLISHED, actor, key, t.getVersion(), rollback ? "rolled-back" : "published");
        return Result.ok(published.get());
    }

    /** Takes the live version offline so the built-in wording applies again. */
    public Result revertToBuiltIn(String key, String actor) {
        if (schemas.find(key).isEmpty()) return Result.of(Status.UNKNOWN_TEMPLATE);
        if (!store.unpublish(key)) return Result.of(Status.NOT_FOUND);
        liveSource.invalidate(key);
        publishEvent(EventType.EMAIL_TEMPLATE_PUBLISHED, actor, key, 0, "reverted-to-built-in");
        return Result.ok(null);
    }

    // ── Preview and test ─────────────────────────────────────────────────────

    /** Renders with sample data. With all three fields null, the draft (else the live version, else the built-in one). */
    public Preview preview(String key, String subject, String html, String text) {
        if (schemas.find(key).isEmpty()) return new Preview(Status.UNKNOWN_TEMPLATE, null, List.of());
        EmailTemplate template;
        if (subject == null && html == null && text == null) {
            Optional<EmailTemplate> current = current(key);
            if (current.isEmpty()) return new Preview(Status.NOT_FOUND, null, List.of());
            template = current.get();
        } else {
            List<String> problems = validate(key, subject, html, text);
            if (!problems.isEmpty()) return new Preview(Status.INVALID, null, problems);
            template = new EmailTemplate(key, subject, blankToNull(html), blankToNull(text));
        }
        return render(key, template);
    }

    /** Sends the draft (else the live version) with sample data to the actor's own address, at most once per 20 seconds. */
    public Result sendTest(String key, String actor) {
        if (schemas.find(key).isEmpty()) return Result.of(Status.UNKNOWN_TEMPLATE);
        if (actor == null) return Result.of(Status.NOT_FOUND);
        long now = clock.millis();
        Long previous = lastTestSend.get(actor);
        if (previous != null && now - previous < TEST_SEND_GAP_MILLIS) return Result.of(Status.RATE_LIMITED);
        BaseUser user = userStore.findById(actor).orElse(null);
        if (user == null || user.getEmail() == null) return Result.of(Status.NOT_FOUND);
        Optional<EmailTemplate> current = current(key);
        if (current.isEmpty()) return Result.of(Status.NOT_FOUND);
        Preview p = render(key, current.get());
        if (p.status() != Status.OK) return new Result(p.status(), null, p.problems());
        lastTestSend.put(actor, now);
        sender.send(EmailMessage.builder().type(key).to(user.getEmail()).subject("[Test] " + p.email().subject())
                .html(p.email().html()).text(p.email().text()).build());
        return Result.ok(null);
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private Optional<EmailTemplate> current(String key) {
        Optional<EmailTemplateRecord> record = store.findDraft(key).or(() -> store.findPublished(key));
        if (record.isPresent()) {
            EmailTemplateRecord r = record.get();
            return Optional.of(new EmailTemplate(key, r.getSubject(), r.getHtml(), r.getText()));
        }
        return builtIn.find(key);
    }

    private Preview render(String key, EmailTemplate template) {
        try {
            RenderedEmail email = renderer.render(template, MailTemplates.sampleContext(key, branding.appName()),
                    mail.footerForKey(key, "preview-user"));
            return new Preview(Status.OK, email, List.of());
        } catch (TemplateRenderException e) {
            return new Preview(Status.INVALID, null, List.of(e.getMessage()));
        }
    }

    private List<String> validate(String key, String subject, String html, String text) {
        List<String> problems = new ArrayList<>();
        if (subject == null || subject.isBlank()) problems.add("Subject must not be blank");
        if (blankToNull(html) == null && blankToNull(text) == null) problems.add("A message needs an HTML or a text body");
        if (!problems.isEmpty()) return problems;
        return TemplateValidator.validate(new EmailTemplate(key, subject, blankToNull(html), blankToNull(text)), schemas.find(key).orElse(null));
    }

    private void publishEvent(EventType type, String actor, String key, int version, String action) {
        try {
            events.publish(AuthEvent.of(type, actor, "email-template", null, null, true,
                    Map.of("template", key, "version", String.valueOf(version), "action", action)));
        } catch (RuntimeException ignored) {
            // the change is already saved; reporting it must not undo it
        }
    }

    private Map<String, Object> view(EmailTemplateRecord r) {
        Map<String, Object> v = view(r.getSubject(), r.getHtml(), r.getText());
        v.put("version", r.getVersion());
        v.put("status", r.getStatus());
        v.put("updatedAt", r.getUpdatedAt());
        v.put("updatedBy", r.getUpdatedBy());
        v.put("publishedAt", r.getPublishedAt());
        v.put("publishedBy", r.getPublishedBy());
        return v;
    }

    private Map<String, Object> view(String subject, String html, String text) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("subject", subject);
        v.put("html", html);
        v.put("text", text);
        return v;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
