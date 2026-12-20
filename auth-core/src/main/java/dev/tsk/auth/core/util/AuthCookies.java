package dev.tsk.auth.core.util;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * The one place that decides what tsk-auth's two cookies look like on the wire. Everything that sets or clears
 * them (login, refresh, logout, account deletion, OAuth2 login) goes through here, so name, path, domain, Secure
 * and SameSite can never differ between flows.
 *
 * <ul>
 *   <li><b>refresh</b> ({@code _rf}): the encrypted refresh token. HttpOnly, sent only to {@link #refreshPath()}.</li>
 *   <li><b>session id</b> ({@code _sid}): the session id and nothing else, deliberately <b>not</b> HttpOnly so a
 *       single-page app can read it after a reload (it cannot be recovered from the encrypted refresh cookie). A
 *       page only sees a cookie whose path covers the page's own path, so {@link #sessionIdPath()} is usually
 *       wider than the refresh path. It must never hold anything secret.</li>
 * </ul>
 *
 * Both paths come from {@code tsk.auth.cookie.*}; nothing here has a default of its own.
 */
public final class AuthCookies {

    private static final Pattern SAFE_VALUE = Pattern.compile("[A-Za-z0-9_-]{1,128}");
    private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9!#$%&'*+.^_`|~-]+");
    private static final Pattern SAFE_PATH = Pattern.compile("/[^;,\\s\\p{Cntrl}]*");
    private static final Pattern SAFE_DOMAIN = Pattern.compile("\\.?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?");
    private static final Set<String> SAME_SITE = Set.of("Strict", "Lax", "None");

    private final String refreshName;
    private final String sessionIdName;
    private final String refreshPath;
    private final String sessionIdPath;
    private final boolean secure;
    private final String sameSite;
    private final String domain;

    /**
     * @param domain optional; null or blank means no Domain attribute (the cookie is host-only)
     * @throws IllegalArgumentException for a value that is not valid in a cookie attribute: these end up in a
     *         response header, so a bad one must stop startup instead of producing a broken or injected header
     */
    public AuthCookies(String refreshName, String sessionIdName, String refreshPath, String sessionIdPath,
                       boolean secure, String sameSite, String domain) {
        this.refreshName = name("tsk.auth.cookie.name", refreshName);
        this.sessionIdName = name("tsk.auth.cookie.session-id-name", sessionIdName);
        this.refreshPath = path("tsk.auth.cookie.path", refreshPath);
        this.sessionIdPath = path("tsk.auth.cookie.session-id-path", sessionIdPath);
        this.secure = secure;
        this.sameSite = sameSite(sameSite);
        this.domain = domain == null || domain.isBlank() ? null : domain(domain.trim());
    }

    public String refreshName()   { return refreshName; }
    public String sessionIdName() { return sessionIdName; }
    public String refreshPath()   { return refreshPath; }
    public String sessionIdPath() { return sessionIdPath; }
    public boolean secure()       { return secure; }

    /** {@code Set-Cookie} header value that stores the encrypted refresh token. */
    public String setRefresh(String value, long maxAgeSeconds) {
        if (value == null || !SAFE_COOKIE_VALUE.matcher(value).matches()) {
            throw new IllegalArgumentException("refresh cookie value is not cookie-safe");
        }
        return refreshName + "=" + value + attributes(refreshPath, maxAgeSeconds, true);
    }

    /** {@code Set-Cookie} header value that expires the refresh cookie. */
    public String clearRefresh() {
        return refreshName + "=" + attributes(refreshPath, 0, true);
    }

    /** {@code Set-Cookie} header value that stores the session id, readable by script. */
    public String setSessionId(String sessionId, long maxAgeSeconds) {
        if (sessionId == null || !SAFE_VALUE.matcher(sessionId).matches()) {
            throw new IllegalArgumentException("session id is not cookie-safe");
        }
        return sessionIdName + "=" + sessionId + attributes(sessionIdPath, maxAgeSeconds, false);
    }

    /** {@code Set-Cookie} header value that expires the session-id cookie. */
    public String clearSessionId() {
        return sessionIdName + "=" + attributes(sessionIdPath, 0, false);
    }

    // base64url / base64 / dots: what an encrypted token can contain; anything that could end the value or the header is out
    private static final Pattern SAFE_COOKIE_VALUE = Pattern.compile("[A-Za-z0-9._~+/=-]{1,8192}");

    private String attributes(String path, long maxAgeSeconds, boolean httpOnly) {
        return "; Path=" + path
                + (domain != null ? "; Domain=" + domain : "")
                + (httpOnly ? "; HttpOnly" : "")
                + "; Max-Age=" + maxAgeSeconds
                + "; SameSite=" + sameSite
                + (secure ? "; Secure" : "");
    }

    private static String name(String property, String v) {
        if (v == null || !SAFE_NAME.matcher(v).matches()) throw bad(property, v, "a cookie name (letters, digits and !#$%&'*+.^_`|~-)");
        return v;
    }

    private static String path(String property, String v) {
        if (v == null || !SAFE_PATH.matcher(v).matches()) throw bad(property, v, "an absolute path such as /v1/auth, or / (no ';', ',' or spaces)");
        return v;
    }

    private static String sameSite(String v) {
        if (v == null) throw bad("tsk.auth.cookie.same-site", null, "Strict, Lax or None");
        for (String s : SAME_SITE) if (s.equalsIgnoreCase(v)) return s;
        throw bad("tsk.auth.cookie.same-site", v, "Strict, Lax or None");
    }

    private static String domain(String v) {
        if (!SAFE_DOMAIN.matcher(v).matches()) throw bad("tsk.auth.cookie.domain", v, "a host name such as example.com");
        return v;
    }

    private static IllegalArgumentException bad(String property, String value, String expected) {
        return new IllegalArgumentException("[tsk-auth] " + property + " must be " + expected + ", but was: " + value);
    }
}
