package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.api.ApiPaths;
import org.springframework.http.server.PathContainer;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.ArrayList;
import java.util.List;

/**
 * Validates and applies {@code tsk.auth.security.public-paths}: extra endpoints an optional module or
 * an app wants reachable without authentication on tsk-auth's security chain.
 *
 * <h3>Why this is strict</h3>
 * The configured paths are added as {@code permitAll} <i>before</i> the admin and authenticated rules
 * (first match wins), so a sloppy pattern would silently expose protected endpoints. Checking prefixes
 * is not enough — {@code /v1/auth/**}, {@code /v1/auth/*}, {@code /v1/auth/ad*} or {@code /v1/auth/{x}/users} all
 * cover protected paths without starting with one. So each pattern is parsed with Spring's own path
 * matcher and rejected if it matches <b>any</b> sample protected path.
 *
 * <h3>Scope</h3>
 * The chain only handles requests under the API base path and the fixed standards paths; a public path elsewhere (for example
 * {@code /health}) would never reach it and would silently do nothing, so that is rejected too — open such
 * paths in your own {@code SecurityFilterChain}.
 */
public final class PublicPathsValidator {

    /** Standards-defined and Spring Security paths outside the base path that the chain also handles. */
    private static final List<String> FIXED_PREFIXES = List.of("/oauth/", "/oauth2/", "/login/oauth2/", "/.well-known/");

    /**
     * Representative protected endpoints, relative to the API base path. If a configured pattern matches any
     * of them it would shadow a protected rule. Keep this in step with the protected areas in
     * AuthSecurityAutoConfiguration and the modules that add authenticated endpoints under the base path.
     */
    static final List<String> PROTECTED_SAMPLES = List.of(
            "", "/admin", "/admin/users", "/admin/users/u1/status", "/admin/signingkeys", "/admin/metadata",
            "/admin/invitations",
            "/sessions", "/sessions/s1",
            "/accounts/u1", "/accounts/u1/email", "/accounts/u1/password", "/accounts/u1/pin",
            "/accounts/u1/credentials", "/accounts/u1/factors", "/accounts/u1/backupcodes", "/accounts/u1/apikeys",
            "/notifications", "/notifications/preferences", "/notifications/n1/read",
            "/authorization/policies", "/authorization/resources", "/admin/clients");

    private static final String PROPERTY = "tsk.auth.security.public-paths";

    private PublicPathsValidator() {}

    /** @throws IllegalStateException naming the offending entry and the property, if any entry is unsafe or ineffective. */
    public static void validate(List<String> paths) {
        validate(paths, ApiPaths.defaults());
    }

    /** As {@link #validate(List)} for an API mounted under {@code api}. */
    public static void validate(List<String> paths, ApiPaths api) {
        if (paths == null) return;
        List<String> handled = new ArrayList<>(FIXED_PREFIXES);
        handled.add(api.base() + "/");
        List<String> protectedSamples = PROTECTED_SAMPLES.stream().map(api::path).toList();
        for (String path : paths) {
            if (path == null || path.isBlank()) {
                throw fail("an entry is blank");
            }
            if (!path.startsWith("/")) {
                throw fail("'" + path + "' must start with '/'");
            }
            PathPattern pattern;
            try {
                pattern = PathPatternParser.defaultInstance.parse(path);
            } catch (RuntimeException e) {
                throw fail("'" + path + "' is not a valid path pattern (" + e.getMessage() + ")");
            }
            for (String sample : protectedSamples) {
                if (pattern.matches(PathContainer.parsePath(sample))) {
                    throw fail("'" + path + "' would also make the protected endpoint " + sample
                            + " public; use a narrower pattern");
                }
            }
            if (handled.stream().noneMatch(path::startsWith)) {
                throw fail("'" + path + "' is outside the URL space tsk-auth's security chain handles ("
                        + String.join(", ", handled) + "), so it would have no effect; open it in your own SecurityFilterChain");
            }
        }
    }

    /** A matcher for the configured paths; matches nothing when the list is empty. Call {@link #validate} first. */
    public static RequestMatcher toMatcher(List<String> paths) {
        if (paths == null || paths.isEmpty()) return request -> false;
        List<RequestMatcher> matchers = new ArrayList<>();
        for (String path : paths) matchers.add(PathPatternRequestMatcher.withDefaults().matcher(path));
        return new OrRequestMatcher(matchers);
    }

    private static IllegalStateException fail(String detail) {
        return new IllegalStateException("[tsk-auth] " + PROPERTY + ": " + detail + ".");
    }
}
