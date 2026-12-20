package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.TokenService;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Handles OAuth2 Client Credentials grant (machine-to-machine).
 *
 * POST /oauth/token
 *   grant_type=client_credentials
 *   client_id=client_xxx
 *   client_secret=secret_xxx
 *   scope=read write
 *
 * Returns a standard OAuth2 token response.
 * No user involved — the subject in the JWT is the clientId.
 */
public class ClientCredentialsService {

    private static final String CHARS =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private final OAuth2ClientStore clientStore;
    private final TokenService      tokenService;
    private final AttemptTracker    attemptTracker;  // nullable — brute-force protection
    private final SecureRandom      random = new SecureRandom();

    private final dev.tsk.auth.core.id.IdAssigner ids;

    public ClientCredentialsService(OAuth2ClientStore clientStore, TokenService tokenService,
                                    AttemptTracker attemptTracker) {
        this(clientStore, tokenService, attemptTracker, dev.tsk.auth.core.id.IdAssigner.withDefaults());
    }

    public ClientCredentialsService(OAuth2ClientStore clientStore, TokenService tokenService,
                                    AttemptTracker attemptTracker, dev.tsk.auth.core.id.IdAssigner ids) {
        this.ids            = ids;
        this.clientStore    = clientStore;
        this.tokenService   = tokenService;
        this.attemptTracker = attemptTracker;
    }

    /** The client asked for a scope it was not registered with (RFC 6749 {@code invalid_scope}). */
    public static class ScopeNotPermittedException extends RuntimeException {
        public ScopeNotPermittedException(String scope) {
            super("Scope not permitted for this client: " + scope);
        }
    }

    public record ClientCreationResult(String clientId, String clientSecret, OAuth2Client record) {}

    public ClientCreationResult createClient(String name, List<String> scopes) {
        String clientId     = "client_" + randomString(16);
        String clientSecret = "secret_" + randomString(32);
        String hashedSecret = ApiKeyService.sha256(clientSecret);

        OAuth2Client client = new OAuth2Client();
        ids.assign(client);   // see ApiKeyService.create: stores need the id
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setName(name);
        client.setScopes(scopes);
        client.setActive(true);
        client.setCreatedAt(Instant.now());

        OAuth2Client saved = clientStore.create(client);
        return new ClientCreationResult(clientId, clientSecret, saved);
    }

    /** Turns a client off. @return false if no such client exists. */
    public boolean deactivateClient(String clientId) {
        if (clientStore.findByClientId(clientId).isEmpty()) return false;
        clientStore.deactivate(clientId);
        return true;
    }

    /**
     * Issues an access token for the client_credentials grant.
     *
     * M-8: brute-force protection — key is "m2m:clientId" so repeated failed attempts
     * for the same client are counted. Lockout policy is defined by AttemptTracker.
     */
    public Optional<String> issueToken(String clientId, String clientSecret, List<String> requestedScopes) {
        String attemptKey = "m2m:" + clientId;
        if (attemptTracker != null && attemptTracker.isLocked(attemptKey)) {
            return Optional.empty();
        }

        Optional<String> result = clientStore.findByClientId(clientId)
                .filter(OAuth2Client::isActive)
                // Constant-time comparison — .equals() short-circuits on the first mismatched
                // byte, a timing side-channel for a secret comparison.
                .filter(c -> java.security.MessageDigest.isEqual(
                        ApiKeyService.sha256(clientSecret).getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        c.getHashedSecret().getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                .map(c -> {
                    if (attemptTracker != null) attemptTracker.recordSuccess(attemptKey);
                    // The scopes become the token's permissions, and the resource servers (and this library's own
                    // admin URL rules) turn them into authorities: a client may ask for fewer scopes than it was
                    // registered with, never for others. Checked after the secret, so only an authenticated client
                    // learns anything about scopes.
                    if (requestedScopes != null && !requestedScopes.isEmpty()) {
                        List<String> allowed = c.getScopes() != null ? c.getScopes() : List.of();
                        for (String scope : requestedScopes) {
                            if (!allowed.contains(scope)) throw new ScopeNotPermittedException(scope);
                        }
                    }
                    List<String> grantedScopes = requestedScopes == null || requestedScopes.isEmpty()
                            ? c.getScopes()
                            : requestedScopes;
                    return tokenService.generateAccessToken(
                            "client:" + clientId,
                            null,
                            "CLIENT",
                            grantedScopes != null ? grantedScopes : List.of(),
                            Map.of("client_id", clientId, "grant_type", "client_credentials")
                    );
                });

        if (result.isEmpty() && attemptTracker != null) {
            attemptTracker.recordFailure(attemptKey);
        }
        return result;
    }

    private String randomString(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.append(CHARS.charAt(random.nextInt(CHARS.length())));
        return sb.toString();
    }
}
