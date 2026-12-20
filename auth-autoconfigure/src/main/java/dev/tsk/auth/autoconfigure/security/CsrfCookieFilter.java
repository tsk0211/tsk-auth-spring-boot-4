package dev.tsk.auth.autoconfigure.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Forces the deferred CSRF token to resolve on every request, so the "XSRF-TOKEN" cookie
 * actually gets written for a client to read before it ever needs to send it back.
 *
 * Spring Security 6's CsrfFilter only exposes the token as a request attribute
 * ("_csrf") holding a deferred/lazy CsrfToken supplier — the cookie is written only once
 * something actually calls CsrfToken#getToken(). Without this filter, an SPA client would
 * never see the cookie at all until some unrelated code path happened to resolve it.
 *
 * This is the exact pattern Spring Security's own reference documentation recommends for a
 * cookie-based CSRF setup serving a single-page application.
 */
public final class CsrfCookieFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                     FilterChain filterChain) throws ServletException, IOException {
        Object attr = request.getAttribute("_csrf");
        if (attr instanceof CsrfToken csrfToken) {
            csrfToken.getToken(); // resolving the deferred token triggers the cookie write
        }
        filterChain.doFilter(request, response);
    }
}
