package dev.tsk.auth.mailer.template;

import dev.tsk.auth.mailer.template.EmailTemplateAdminService.Result;
import dev.tsk.auth.spring.authorize.Authorize;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** Default {@link EmailTemplateAdminApi}: every method needs {@code system:ownership}. */
@RestController
public class TskEmailTemplateAdminController implements EmailTemplateAdminApi {

    private static final String OWNERSHIP = "system:ownership";

    private final EmailTemplateAdminService service;

    public TskEmailTemplateAdminController(EmailTemplateAdminService service) {
        this.service = service;
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> list() {
        return ResponseEntity.ok(service.overview());
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> schema() {
        return ResponseEntity.ok(service.schemas());
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> get(String key) {
        return service.detail(key).<ResponseEntity<?>>map(ResponseEntity::ok).orElseGet(() -> notFound("unknown_template"));
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> saveDraft(String key, DraftRequest body, Authentication auth) {
        if (body == null) return badRequest();
        return respond(service.saveDraft(key, body.subject(), body.html(), body.text(), actor(auth)));
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> deleteDraft(String key, Authentication auth) {
        return respond(service.deleteDraft(key, actor(auth)));
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> preview(String key, DraftRequest body) {
        var p = body == null ? service.preview(key, null, null, null) : service.preview(key, body.subject(), body.html(), body.text());
        return switch (p.status()) {
            case OK -> ResponseEntity.ok(Map.of("subject", p.email().subject(), "html", p.email().html() == null ? "" : p.email().html(),
                    "text", p.email().text()));
            case INVALID -> unprocessable(p.problems());
            case UNKNOWN_TEMPLATE -> notFound("unknown_template");
            default -> notFound("no_template_to_preview");
        };
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> test(String key, Authentication auth) {
        return respond(service.sendTest(key, actor(auth)));
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> publish(String key, PublishRequest body, Authentication auth) {
        return respond(service.publish(key, body == null ? null : body.version(), actor(auth)));
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> revert(String key, Authentication auth) {
        return respond(service.revertToBuiltIn(key, actor(auth)));
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private ResponseEntity<?> respond(Result r) {
        return switch (r.status()) {
            case OK -> ResponseEntity.ok(r.record() == null ? Map.of("ok", true) : r.record());
            case UNKNOWN_TEMPLATE -> notFound("unknown_template");
            case NOT_FOUND -> notFound("nothing_to_do");
            case INVALID -> unprocessable(r.problems());
            case RATE_LIMITED -> ResponseEntity.status(429).body(Map.of("error", "wait_a_moment"));
        };
    }

    private static String actor(Authentication auth) {
        return auth != null ? auth.getName() : null;
    }

    private static ResponseEntity<?> notFound(String error) {
        return ResponseEntity.status(404).body(Map.of("error", error));
    }

    private static ResponseEntity<?> badRequest() {
        return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
    }

    private static ResponseEntity<?> unprocessable(List<String> problems) {
        return ResponseEntity.unprocessableEntity().body(Map.of("error", "invalid_template", "problems", problems));
    }
}
