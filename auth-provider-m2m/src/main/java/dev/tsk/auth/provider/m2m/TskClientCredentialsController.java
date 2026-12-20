package dev.tsk.auth.provider.m2m;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.*;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Default {@link ClientCredentialsApi}: the client_credentials grant, answering as RFC 6749 §5.1 says. */
@RestController
public class TskClientCredentialsController implements ClientCredentialsApi {

    private final ClientCredentialsService service;

    public TskClientCredentialsController(ClientCredentialsService service) {
        this.service = service;
    }

    @Override
    public ResponseEntity<Map<String, Object>> token(
            @RequestParam MultiValueMap<String, String> params) {

        String grantType    = params.getFirst("grant_type");
        String clientId     = params.getFirst("client_id");
        String clientSecret = params.getFirst("client_secret");
        String scopeParam   = params.getFirst("scope");

        if (!"client_credentials".equals(grantType)) {
            return errorResponse("unsupported_grant_type", "Only client_credentials is supported");
        }
        if (clientId == null || clientSecret == null) {
            return errorResponse("invalid_request", "client_id and client_secret are required");
        }

        List<String> scopes = scopeParam != null
                ? Arrays.asList(scopeParam.trim().split("\\s+"))
                : null;

        Optional<String> tokenOpt;
        try {
            tokenOpt = service.issueToken(clientId, clientSecret, scopes);
        } catch (ClientCredentialsService.ScopeNotPermittedException e) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("error", "invalid_scope");
            body.put("error_description", "The requested scope is not permitted for this client");
            return ResponseEntity.badRequest().body(body);
        }
        if (tokenOpt.isEmpty()) {
            return errorResponse("invalid_client", "Invalid client credentials");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", tokenOpt.get());
        body.put("token_type", "Bearer");
        body.put("expires_in", 300);
        return ResponseEntity.ok(body);
    }

    private ResponseEntity<Map<String, Object>> errorResponse(String error, String description) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error);
        body.put("error_description", description);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
    }
}
