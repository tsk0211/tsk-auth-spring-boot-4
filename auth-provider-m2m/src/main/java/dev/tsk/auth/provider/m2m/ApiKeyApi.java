package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

import java.security.Principal;
import java.util.List;

/**
 * A signed-in user's own API keys: {@code POST|GET /accounts/{id}/apikeys}, {@code DELETE /accounts/{id}/apikeys/{keyId}}.
 * The account id must be the caller's own (403 otherwise).
 *
 * <ul>
 *   <li>The raw key is returned <b>once</b>, in the create response. Only its hash is stored, so a lost key
 *       cannot be recovered — the user revokes it and creates another.</li>
 *   <li>Scopes are required; {@code ["*"]} is the explicit way to say "full access". A key can never
 *       exceed its owner's permissions, and {@code @Authorize} additionally restricts it to its scopes.</li>
 *   <li>A request authenticated <i>by an API key</i> cannot create, list or revoke keys — otherwise one leaked
 *       key could mint itself replacements and outlive its own revocation.</li>
 *   <li>Another user's key is reported as 404, the same as a missing one — no existence oracle.</li>
 * </ul>
 *
 * Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/accounts/{id}/apikeys")
public interface ApiKeyApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> create(@PathVariable("id") String accountId, @Valid @RequestBody CreateApiKeyRequest req,
                             Principal principal, HttpServletRequest http);

    @GetMapping
    ResponseEntity<?> list(@PathVariable("id") String accountId, Principal principal);

    @DeleteMapping("/{keyId}")
    ResponseEntity<?> revoke(@PathVariable("id") String accountId, @PathVariable("keyId") String keyId,
                             Principal principal, HttpServletRequest http);

    class CreateApiKeyRequest {
        @NotBlank(message = "name is required")
        @Size(max = 100, message = "name must be at most 100 characters")
        private String name;

        @NotEmpty(message = "scopes are required — use [\"*\"] for full access")
        @Size(max = 50, message = "at most 50 scopes per key")
        private List<@Pattern(regexp = "^[A-Za-z0-9_*:.\\-]{1,64}$",
                message = "scopes may contain letters, digits and _ * : . - (max 64 characters)") String> scopes;

        @Min(value = 1, message = "validityDays must be at least 1")
        @Max(value = 3650, message = "validityDays must be at most 3650")
        private Integer validityDays;

        public String getName() { return name; }
        public void setName(String v) { this.name = v; }
        public List<String> getScopes() { return scopes; }
        public void setScopes(List<String> v) { this.scopes = v; }
        public Integer getValidityDays() { return validityDays; }
        public void setValidityDays(Integer v) { this.validityDays = v; }
    }
}
