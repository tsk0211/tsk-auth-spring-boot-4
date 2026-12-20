package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Signing keys. {@code POST /admin/signingkeys {"type": "ACCESS" | "REFRESH" | "COOKIE"}} creates a new ACTIVE key of that
 * type, which <i>is</i> rotation: the current ACTIVE key becomes RETIRING (still validating, still in the JWKS document),
 * so it is a zero-downtime operation whose drain window is one token lifetime. Answers 201 with the old and new key ids.
 *
 * <ul>
 *   <li>ACCESS: RS256 key that signs access tokens</li>
 *   <li>REFRESH: RS256 key that signs refresh tokens</li>
 *   <li>COOKIE: AES256 key that encrypts the refresh cookie</li>
 * </ul>
 *
 * Signing keys are the platform's; the keys a person creates for their own scripts are API keys
 * ({@code /accounts/{id}/apikeys}). Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/admin/signingkeys")
public interface SigningKeyAdminApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> rotate(@Valid @RequestBody RotateRequest req, Authentication authentication,
                             HttpServletRequest request);

    class RotateRequest {
        @NotBlank(message = "type is required")
        @Size(max = 16, message = "type must be at most 16 characters")
        private String type;

        public RotateRequest() {}
        public RotateRequest(String type) { this.type = type; }

        public String getType() { return type; }
        public void setType(String type) { this.type = type; }
    }
}
