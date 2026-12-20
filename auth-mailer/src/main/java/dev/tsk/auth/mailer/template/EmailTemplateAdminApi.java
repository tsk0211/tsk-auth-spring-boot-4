package dev.tsk.auth.mailer.template;

import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * The OWNER's editor for email wording, under {@code /admin/email/templates}. Nouns only: a preview or a test
 * is something you create, and "published" is a state you put a template in.
 *
 * <pre>
 * GET    /admin/email/templates                  every message: published/draft versions, has built-in
 * GET    /admin/email/templates/schema           every message and the fields it accepts
 * GET    /admin/email/templates/{key}            built-in, live, draft and version history of one message
 * PUT    /admin/email/templates/{key}/draft      save the draft  {subject, html, text}
 * DELETE /admin/email/templates/{key}/draft      discard the draft
 * POST   /admin/email/templates/{key}/previews   render with sample data (body optional: else the draft)
 * POST   /admin/email/templates/{key}/tests      mail the sample to the OWNER's own address
 * PUT    /admin/email/templates/{key}/published  {version?} publish the draft, or roll back to a version
 * DELETE /admin/email/templates/{key}/published  back to the built-in wording
 * </pre>
 *
 * The default implementation takes two gates, as for key rotation: the path is under {@code /admin/**}, which the
 * security chain already limits to {@code identity:user-read}; then {@code @Authorize("system:ownership")} applies the
 * real check through the policy engine. Ownership is held by the single OWNER account only, so no one else can change
 * what the application emails to its users. Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/admin/email/templates")
public interface EmailTemplateAdminApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> list();

    @GetMapping("/schema")
    ResponseEntity<?> schema();

    @GetMapping("/{key}")
    ResponseEntity<?> get(@PathVariable("key") String key);

    @PutMapping("/{key}/draft")
    ResponseEntity<?> saveDraft(@PathVariable("key") String key, @RequestBody(required = false) DraftRequest body,
                                Authentication auth);

    @DeleteMapping("/{key}/draft")
    ResponseEntity<?> deleteDraft(@PathVariable("key") String key, Authentication auth);

    @PostMapping("/{key}/previews")
    ResponseEntity<?> preview(@PathVariable("key") String key, @RequestBody(required = false) DraftRequest body);

    @PostMapping("/{key}/tests")
    ResponseEntity<?> test(@PathVariable("key") String key, Authentication auth);

    @PutMapping("/{key}/published")
    ResponseEntity<?> publish(@PathVariable("key") String key, @RequestBody(required = false) PublishRequest body,
                              Authentication auth);

    @DeleteMapping("/{key}/published")
    ResponseEntity<?> revert(@PathVariable("key") String key, Authentication auth);

    record DraftRequest(String subject, String html, String text) {}

    record PublishRequest(Integer version) {}
}
