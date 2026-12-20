package dev.tsk.auth.core.api;

/**
 * The base path every {@link TskAuthApi} is mounted under, and helpers to build full paths from it
 * (security rules, cookie paths, tests). Resolved once from {@code tsk.auth.api.base-path}.
 */
public final class ApiPaths {

    /** A base path must not hold whitespace, ?, #, {, } or *. */
    private static final java.util.regex.Pattern FORBIDDEN_CHARS = java.util.regex.Pattern.compile("[\\s?#{}*]");

    /** Property that sets the base path. */
    public static final String PROPERTY = "tsk.auth.api.base-path";

    /** Used when the property is not set. */
    public static final String DEFAULT_BASE_PATH = "/v1/auth";

    private final String base;

    private ApiPaths(String base) {
        this.base = base;
    }

    /**
     * @param configured the property value; null or blank means the default
     * @throws IllegalArgumentException if it does not start with "/", ends with "/", or contains whitespace,
     *         "?", "#", ".." or "{": a bad base would silently mis-mount (or expose) every route
     */
    public static ApiPaths of(String configured) {
        String b = configured == null || configured.isBlank() ? DEFAULT_BASE_PATH : configured.trim();
        if (!b.startsWith("/") || (b.length() > 1 && b.endsWith("/")) || FORBIDDEN_CHARS.matcher(b).find() || b.contains("..")) {
            throw new IllegalArgumentException("[tsk-auth] " + PROPERTY + " must be an absolute path such as /v1/auth "
                    + "(starts with /, no trailing /, no spaces, ?, #, .., { or *), but was: " + configured);
        }
        return new ApiPaths(b.equals("/") ? "" : b);
    }

    public static ApiPaths defaults() {
        return of(null);
    }

    /** The base path, e.g. {@code /v1/auth} (empty when mounted at the root). */
    public String base() {
        return base;
    }

    /** {@code path("/sessions")} is {@code /v1/auth/sessions}. {@code sub} must start with "/". */
    public String path(String sub) {
        return base + sub;
    }

    /** Every path below the base, as a security pattern: {@code /v1/auth/**}. */
    public String all() {
        return base + "/**";
    }
}
