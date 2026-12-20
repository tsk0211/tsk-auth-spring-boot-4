package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Cookie}; use that type in application code.
 */
public class CookieSettings {
    /** HttpOnly refresh-token cookie (encrypted). */
    private String  name     = "_rf";
    /** JS-readable companion cookie holding only the session id (an identifier, never a secret). */
    private String  sessionIdName = "_sid";
    private boolean secure   = true;
    private String  sameSite = "Strict";
    /** Domain attribute for both cookies. Blank (the default) = no attribute, so the cookies are host-only. */
    private String  domain;
    /**
     * Path attribute of the refresh cookie ({@code _rf}), the only cookie that authenticates anyone. Set it to
     * the API base path ({@code /v1/auth}) so the browser sends it to the auth endpoints and nowhere else; a
     * wider path such as {@code /} also works. Blank (unset) = follow {@code tsk.auth.api.base-path}.
     * Example: tsk.auth.cookie.path: /v1/auth
     */
    private String  path;
    /**
     * Path attribute of the script-readable session-id cookie ({@code _sid}). A page can only read a cookie whose
     * path covers the page's own path, so a single-page app served from {@code /} needs {@code /} here even when
     * {@link #path} is narrower. Blank (unset) = the same as {@link #path}.
     */
    private String  sessionIdPath;

    public String  getName()                    { return name; }
    public void    setName(String name)         { this.name = name; }

    public String  getSessionIdName()                  { return sessionIdName; }
    public void    setSessionIdName(String v)          { this.sessionIdName = v; }

    public boolean isSecure()                   { return secure; }
    public void    setSecure(boolean secure)    { this.secure = secure; }

    public String  getSameSite()                { return sameSite; }
    public void    setSameSite(String sameSite) { this.sameSite = sameSite; }

    public String  getDomain()                  { return domain; }
    public void    setDomain(String domain)     { this.domain = domain; }

    public String  getPath()                    { return path; }
    public void    setPath(String path)         { this.path = path; }

    public String  getSessionIdPath()                  { return sessionIdPath; }
    public void    setSessionIdPath(String v)          { this.sessionIdPath = v; }
}
