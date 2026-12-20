package dev.tsk.auth.mailer.unsubscribe;

import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Map;

/**
 * {@code POST /notifications/optouts}: opt out of non-critical email. Creating the opt-out is the noun form of
 * "unsubscribe". Public, because the recipient may not own an account they can sign in to; authority comes from the
 * signed token, nothing else. POST only: link prefetchers fetch GET URLs.
 *
 * Two shapes: JSON {@code {"token": "..."}} from your frontend page, and the form post mail clients send for one-click
 * unsubscribe (RFC 8058: body {@code List-Unsubscribe=One-Click}, token in the URL).
 */
@RequestMapping("/notifications/optouts")
public interface OptOutApi extends TskAuthApi {

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, Object>> fromFrontend(@RequestBody(required = false) OptOutRequest body);

    @PostMapping(consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<Map<String, Object>> oneClick(@RequestParam(name = "token", required = false) String token);

    record OptOutRequest(String token) {}
}
