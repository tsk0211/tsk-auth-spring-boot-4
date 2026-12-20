package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.api.ApiPaths;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Decides whether a request must be refused because the signed-in user's email is not verified.
 *
 * <p>{@code tsk.auth.security.require-verified-email} is the switch: off by default, and nothing here applies
 * unless it is true. When it is true:
 * <ul>
 *   <li>with {@code tsk.auth.security.verified-email-required-paths} set, only requests matching one of those
 *       entries need a verified email; everything else stays open to unverified users. An entry is an Ant-style path,
 *       optionally prefixed with an HTTP method: {@code /api/orders/**}, {@code POST:/api/payments/**};</li>
 *   <li>with that list empty, every request needs one (the safe reading of "strict"), except the paths a user needs
 *       in order to <i>become</i> verified or to leave (see {@link #DEFAULT_EXEMPT}; extend with
 *       {@code tsk.auth.security.verified-email-exempt-paths}).</li>
 * </ul>
 * The exempt paths always win over the required ones, so an unverified user can never be locked out of verifying.
 *
 * <p>Machine tokens (client-credentials) belong to no mailbox and are never subject to this check. The claim is read
 * from the token, so there is no per-request lookup; a user who has just verified sees access open at their next
 * token refresh, which the verification response asks the client to do.
 */
public final class VerifiedEmailPolicy {

    /**
     * Requests always open to an unverified user, below the API base path: the ones a user needs to become verified
     * or to leave (an entry may carry a method, "DELETE:/path"). Listing sessions is not among them. NOTE: keep in
     * step with the endpoint names when they change.
     */
    public static List<String> defaultExempt(ApiPaths api) {
        return List.of(
                api.path("/verifications"), api.path("/verifications/**"),
                "POST:" + api.path("/sessions/*/tokens"),
                "DELETE:" + api.path("/sessions"), "DELETE:" + api.path("/sessions/*"),
                api.path("/accounts/*"), api.path("/accounts/*/email"), api.path("/accounts/*/password"),
                api.path("/accounts/*/pin"), api.path("/accounts/*/credentials"));
    }

    /** {@link #defaultExempt} for the default base path. */
    public static final List<String> DEFAULT_EXEMPT = defaultExempt(ApiPaths.defaults());

    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");
    private static final Pattern ENTRY = Pattern.compile("^(?:([A-Za-z]+):)?(/.*)$");
    private static final PathPatternParser PARSER = new PathPatternParser();
    private static final VerifiedEmailPolicy OFF = new VerifiedEmailPolicy(false, List.of(), List.of());

    private record Rule(String method, PathPattern pattern) {
        boolean matches(String requestMethod, PathContainer path) {
            if (method != null && (requestMethod == null || !method.equalsIgnoreCase(requestMethod))) return false;
            return pattern.matches(path);
        }
    }

    private final boolean required;
    private final List<Rule> exempt = new ArrayList<>();
    private final List<Rule> requiredRules = new ArrayList<>();

    public VerifiedEmailPolicy(boolean required, List<String> extraExemptPaths) {
        this(required, List.of(), extraExemptPaths);
    }

    public VerifiedEmailPolicy(boolean required, List<String> requiredPaths, List<String> extraExemptPaths) {
        this(required, requiredPaths, extraExemptPaths, ApiPaths.defaults());
    }

    public VerifiedEmailPolicy(boolean required, List<String> requiredPaths, List<String> extraExemptPaths, ApiPaths api) {
        this.required = required;
        for (String p : defaultExempt(api)) exempt.add(parseRule(p));
        if (extraExemptPaths != null) {
            for (String p : extraExemptPaths) {
                if (p != null && !p.isBlank()) exempt.add(parseRule(p.trim()));
            }
        }
        if (requiredPaths != null) {
            for (String entry : requiredPaths) {
                if (entry != null && !entry.isBlank()) requiredRules.add(parseRule(entry.trim()));
            }
        }
    }

    private static Rule parseRule(String entry) {
        Matcher m = ENTRY.matcher(entry);
        if (!m.matches()) {
            throw new IllegalArgumentException("tsk.auth.security.verified-email-required-paths entry '" + entry
                    + "' must be an Ant path starting with '/', optionally prefixed with a method, e.g. 'POST:/api/orders/**'.");
        }
        String method = m.group(1) == null ? null : m.group(1).toUpperCase(Locale.ROOT);
        if (method != null && !METHODS.contains(method)) {
            throw new IllegalArgumentException("tsk.auth.security.verified-email-required-paths entry '" + entry
                    + "' has an unknown HTTP method '" + m.group(1) + "'.");
        }
        return new Rule(method, PARSER.parse(m.group(2)));
    }

    public static VerifiedEmailPolicy off() { return OFF; }

    public boolean required() { return required; }

    public boolean blocks(String path, Map<String, Object> claims) {
        return blocks(null, path, claims);
    }

    /**
     * @param method request method (null matches only entries without a method)
     * @param path   request path without the context path (null is treated as "not exempt")
     */
    public boolean blocks(String method, String path, Map<String, Object> claims) {
        if (!required || claims == null) return false;
        if ("client_credentials".equals(claims.get("grant_type"))) return false;
        if (Boolean.TRUE.equals(claims.get("email_verified"))) return false;
        if (path == null) return true;
        PathContainer container = PathContainer.parsePath(path);
        for (Rule r : exempt) {
            if (r.matches(method, container)) return false;
        }
        if (requiredRules.isEmpty()) return true;
        for (Rule r : requiredRules) {
            if (r.matches(method, container)) return true;
        }
        return false;
    }
}
