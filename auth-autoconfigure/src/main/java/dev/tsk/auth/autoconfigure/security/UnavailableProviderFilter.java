package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.ProviderCatalog;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Sends a browser that follows a link for a provider that is not live back to the site's own login or sign-up page,
 * with {@code ?reason=provider_unavailable&provider=<id>}, instead of the bare 500 Spring answers with for an unknown
 * registration. It catches the stale button: a page loaded before a rolling restart, or a bookmarked link, for a
 * provider that has since been switched off or never set up.
 *
 * Covers the start of a sign-in ({@code /oauth2/authorization/{id}}) and the provider's return
 * ({@code /login/oauth2/code/{id}}). Sits in front of Spring's OAuth2 filters in tsk-auth's chain only.
 */
public class UnavailableProviderFilter extends OncePerRequestFilter {

    private static final Pattern PROVIDER_PATH =
            Pattern.compile("^/(?:oauth2/authorization|login/oauth2/code)/([^/]+)$");

    private final ProviderCatalog catalog;
    private final String redirectBaseUrl;
    private final String loginPage;
    private final String signupPage;

    public UnavailableProviderFilter(ProviderCatalog catalog, String redirectBaseUrl, String loginPage, String signupPage) {
        this.catalog = catalog;
        this.redirectBaseUrl = redirectBaseUrl;
        this.loginPage = loginPage;
        this.signupPage = signupPage;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        Matcher m = PROVIDER_PATH.matcher(path);
        if (m.matches() && !catalog.isLive(m.group(1))) {
            // A person who pressed "sign up" goes back to the sign-up page; anything else to the login page.
            String page = "signup".equalsIgnoreCase(request.getParameter("intent")) ? signupPage : loginPage;
            response.sendRedirect(redirectBaseUrl + page + "?reason=provider_unavailable&provider="
                    + URLEncoder.encode(m.group(1), StandardCharsets.UTF_8));
            return;
        }
        chain.doFilter(request, response);
    }
}
