package dev.tsk.auth.provider.m2m;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Map;

/**
 * Standard OAuth2 token endpoint for the client_credentials grant (RFC 6749 §5.1).
 *
 * <pre>
 * POST /oauth/token
 *   Content-Type: application/x-www-form-urlencoded
 *   grant_type=client_credentials&amp;client_id=...&amp;client_secret=...&amp;scope=read write
 * </pre>
 *
 * Deliberately <b>not</b> a {@code TskAuthApi}: its path is fixed by the standard and unversioned, so the API
 * base path does not apply to it.
 */
@RequestMapping("/oauth")
public interface ClientCredentialsApi {

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<Map<String, Object>> token(@RequestParam MultiValueMap<String, String> params);
}
