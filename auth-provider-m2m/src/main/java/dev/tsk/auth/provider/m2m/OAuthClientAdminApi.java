package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

import java.security.Principal;
import java.util.List;

/**
 * Admin management of OAuth2 client-credentials clients: {@code POST /admin/clients}, {@code DELETE /admin/clients/{clientId}}.
 *
 * Under {@code /admin/**}, which the security chain already restricts to holders of {@code identity:user-read}; on
 * top of that the default implementation requires {@code system:config} through {@code @Authorize}. The client
 * secret is returned once, at creation, and only its hash is stored.
 */
@RequestMapping("/admin/clients")
public interface OAuthClientAdminApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> create(@Valid @RequestBody CreateClientRequest req, Principal principal);

    @DeleteMapping("/{clientId}")
    ResponseEntity<?> deactivate(@PathVariable("clientId") String clientId, Principal principal);

    class CreateClientRequest {
        @NotBlank(message = "name is required")
        @Size(max = 100, message = "name must be at most 100 characters")
        private String name;

        @NotEmpty(message = "scopes are required")
        @Size(max = 50, message = "at most 50 scopes per client")
        private List<@Pattern(regexp = "^[A-Za-z0-9_*:.\\-]{1,64}$",
                message = "scopes may contain letters, digits and _ * : . - (max 64 characters)") String> scopes;

        public String getName() { return name; }
        public void setName(String v) { this.name = v; }
        public List<String> getScopes() { return scopes; }
        public void setScopes(List<String> v) { this.scopes = v; }
    }
}
