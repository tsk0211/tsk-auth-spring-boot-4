package dev.tsk.auth.mailer.unsubscribe;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Default {@link OptOutApi}: the work is {@link UnsubscribeService}'s. */
@RestController
public class TskOptOutController implements OptOutApi {

    private final UnsubscribeService service;

    public TskOptOutController(UnsubscribeService service) {
        this.service = service;
    }

    @Override
    public ResponseEntity<Map<String, Object>> fromFrontend(OptOutRequest body) {
        return respond(body == null ? null : body.token());
    }

    @Override
    public ResponseEntity<Map<String, Object>> oneClick(String token) {
        return respond(token);
    }

    private ResponseEntity<Map<String, Object>> respond(String token) {
        if (!service.unsubscribe(token)) {
            return ResponseEntity.badRequest().body(Map.of("error", "invalid_token"));
        }
        // 200 even when repeated: an opt-out is idempotent.
        return ResponseEntity.ok(Map.of(
                "unsubscribed", true,
                "level", "CRITICAL",
                "message", "You will now receive critical security alerts only. Those cannot be turned off."));
    }
}
