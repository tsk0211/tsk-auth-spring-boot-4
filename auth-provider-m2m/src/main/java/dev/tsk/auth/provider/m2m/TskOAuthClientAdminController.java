package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.spring.authorize.Authorize;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Default {@link OAuthClientAdminApi}. */
@RestController
public class TskOAuthClientAdminController implements OAuthClientAdminApi {

    private final ClientCredentialsService service;
    private final AuthEventPublisher events;

    public TskOAuthClientAdminController(ClientCredentialsService service, AuthEventPublisher events) {
        this.service = service;
        this.events = events;
    }

    @Override
    @Authorize("system:config")
    public ResponseEntity<?> create(CreateClientRequest req, Principal principal) {
        ClientCredentialsService.ClientCreationResult created =
                service.createClient(req.getName().trim(), List.copyOf(req.getScopes()));
        events.publish(AuthEvent.of(EventType.OAUTH_CLIENT_CREATED, principal.getName(), "OAUTH_CLIENT", null, null, true,
                Map.of("clientId", created.clientId(), "name", req.getName().trim())));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("clientId", created.clientId());
        body.put("clientSecret", created.clientSecret());   // the only time it is ever shown
        body.put("name", created.record().getName());
        body.put("scopes", created.record().getScopes());
        body.put("message", "Copy the client secret now — it is shown only once and cannot be recovered.");
        return ResponseEntity.status(HttpStatus.CREATED).body(body);
    }

    @Override
    @Authorize("system:config")
    public ResponseEntity<?> deactivate(String clientId, Principal principal) {
        if (!service.deactivateClient(clientId)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("success", false, "code", "CLIENT_NOT_FOUND", "message", "Client not found."));
        }
        events.publish(AuthEvent.of(EventType.OAUTH_CLIENT_DEACTIVATED, principal.getName(), "OAUTH_CLIENT", null, null, true,
                Map.of("clientId", clientId)));
        return ResponseEntity.ok(Map.of("message", "Client deactivated."));
    }
}
