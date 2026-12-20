package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.CookieEncryptor;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Keeps the in-flight OAuth authorization request (its {@code state}, the PKCE verifier, the OIDC nonce and the
 * {@link OAuthIntent}) in an encrypted cookie instead of the server's HTTP session.
 *
 * <p>Why: with the session store, the callback only works if it reaches the instance that started the sign-in, so
 * every deployment with more than one instance needs sticky sessions or a shared session store. A cookie travels
 * with the browser, so any instance can finish the sign-in, and no session is created at all.
 *
 * <ul>
 *   <li><b>Where it lives:</b> on the API's own host, set when the browser is sent to the provider and read when the
 *       provider sends it back to {@code /login/oauth2/code/*}. The page that started the sign-in may be on another
 *       host (a CDN-served single-page app): it only navigates the browser to the API, and the API's cookie is
 *       first-party there.</li>
 *   <li><b>SameSite=Lax, on purpose:</b> the provider's redirect back is a cross-site top-level navigation, and a
 *       {@code Strict} cookie is not sent on one. {@code Lax} is, and still keeps the cookie out of cross-site
 *       sub-requests.</li>
 *   <li><b>Protected:</b> HttpOnly, Secure when the other cookies are, scoped to the callback path, encrypted and
 *       authenticated with the same key as the refresh cookie (the PKCE verifier must not be readable), and gone
 *       after 10 minutes or as soon as the callback consumes it.</li>
 *   <li><b>One cookie per request</b> (named from a hash of its {@code state}), so two tabs signing in at once do not
 *       overwrite each other.</li>
 * </ul>
 *
 * When the callback removes the request, the {@link OAuthIntent} it carried is left on the HTTP request for the user
 * services ({@link OAuthIntent#current()}).
 */
public class CookieAuthorizationRequestRepository implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

    private static final Logger log = LoggerFactory.getLogger(CookieAuthorizationRequestRepository.class);

    static final String COOKIE_PREFIX = "tsk_oauth_";
    static final String CALLBACK_PATH = "/login/oauth2/code";
    static final int MAX_AGE_SECONDS = 600;

    /** The part of an authorization request the callback needs; everything else is rebuilt or not needed after the redirect. */
    record Stored(String authorizationUri, String clientId, String redirectUri, Set<String> scopes,
                  String state, Map<String, String> attributes) {}

    private final CookieEncryptor encryptor;
    private final boolean secure;
    private final ObjectMapper mapper;

    public CookieAuthorizationRequestRepository(CookieEncryptor encryptor, boolean secure, ObjectMapper mapper) {
        this.encryptor = encryptor;
        this.secure = secure;
        this.mapper = mapper;
    }

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        String state = request.getParameter("state");
        if (state == null || state.isBlank()) return null;
        return read(request, cookieName(state));
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorizationRequest,
                                         HttpServletRequest request, HttpServletResponse response) {
        if (authorizationRequest == null) return;
        Map<String, String> attributes = new LinkedHashMap<>();
        authorizationRequest.getAttributes().forEach((k, v) -> {
            if (v instanceof String s) attributes.put(k, s);
        });
        Stored stored = new Stored(authorizationRequest.getAuthorizationUri(), authorizationRequest.getClientId(),
                authorizationRequest.getRedirectUri(), new LinkedHashSet<>(authorizationRequest.getScopes()),
                authorizationRequest.getState(), attributes);
        String value;
        try {
            value = encryptor.encrypt(mapper.writeValueAsString(stored));
        } catch (Exception e) {
            throw new IllegalStateException("[tsk-auth] could not store the OAuth authorization request", e);
        }
        response.addHeader("Set-Cookie", header(cookieName(authorizationRequest.getState()), value,
                request.getContextPath() + CALLBACK_PATH, MAX_AGE_SECONDS));
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        String state = request.getParameter("state");
        if (state == null || state.isBlank()) return null;
        String name = cookieName(state);
        OAuth2AuthorizationRequest found = read(request, name);
        if (found == null) return null;
        // Used once: clear it, and hand the intent it carried to the user services.
        response.addHeader("Set-Cookie", header(name, "", request.getContextPath() + CALLBACK_PATH, 0));
        Object intent = found.getAttribute(OAuthIntent.ATTRIBUTE);
        request.setAttribute(OAuthIntent.REQUEST_ATTRIBUTE, OAuthIntent.parse(intent instanceof String s ? s : null));
        return found;
    }

    private OAuth2AuthorizationRequest read(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return null;
        for (Cookie c : cookies) {
            if (!name.equals(c.getName())) continue;
            try {
                Stored s = mapper.readValue(encryptor.decrypt(c.getValue()), Stored.class);
                return OAuth2AuthorizationRequest.authorizationCode()
                        .authorizationUri(s.authorizationUri())
                        .clientId(s.clientId())
                        .redirectUri(s.redirectUri())
                        .scopes(s.scopes())
                        .state(s.state())
                        .attributes(a -> a.putAll(s.attributes()))
                        .build();
            } catch (Exception e) {
                // Tampered, expired key, or garbage: the same as no request, which Spring answers with an error.
                log.warn("[tsk-auth/oauth2] ignoring an unreadable OAuth state cookie: {}", e.getClass().getSimpleName());
                return null;
            }
        }
        return null;
    }

    private String header(String name, String value, String path, int maxAgeSeconds) {
        return name + "=" + value
                + "; Path=" + path
                + "; HttpOnly"
                + "; Max-Age=" + maxAgeSeconds
                + "; SameSite=Lax"
                + (secure ? "; Secure" : "");
    }

    /** {@code tsk_oauth_} + a hash of the state: cookie-safe whatever the state contains, and not the state itself. */
    static String cookieName(String state) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(state.getBytes(StandardCharsets.UTF_8));
            return COOKIE_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(digest).substring(0, 22);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
