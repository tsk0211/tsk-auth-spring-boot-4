package dev.tsk.auth.provider.oauth2;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

public class OAuth2FailureHandler implements AuthenticationFailureHandler {

    private static final Logger log = LoggerFactory.getLogger(OAuth2FailureHandler.class);

    private final String redirectBaseUrl;
    private final String loginPage;
    private final String signupPage;

    public OAuth2FailureHandler(String redirectBaseUrl) {
        this(redirectBaseUrl, "/auth/login", "/auth/signup");
    }

    /**
     * @param loginPage  frontend page (path on {@code redirectBaseUrl}) for someone who tried to sign up but has an account
     * @param signupPage frontend page for someone who tried to log in but has no account
     */
    public OAuth2FailureHandler(String redirectBaseUrl, String loginPage, String signupPage) {
        this.redirectBaseUrl = redirectBaseUrl;
        this.loginPage = loginPage;
        this.signupPage = signupPage;
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request,
                                        HttpServletResponse response,
                                        AuthenticationException exception) throws IOException {
        log.warn("OAuth2 authentication failed: {}", exception.getMessage());
        String code = exception instanceof OAuth2AuthenticationException oauth && oauth.getError() != null
                ? oauth.getError().getErrorCode() : null;
        // Not errors the person caused by doing something wrong, but a fork in the road: send them where it continues.
        if ("account_not_found".equals(code)) {
            response.sendRedirect(redirectBaseUrl + signupPage + "?reason=account_not_found");
            return;
        }
        if ("account_exists".equals(code)) {
            response.sendRedirect(redirectBaseUrl + loginPage + "?reason=account_exists");
            return;
        }
        String error = URLEncoder.encode(String.valueOf(exception.getMessage()), StandardCharsets.UTF_8);
        String target = redirectBaseUrl + "/auth/callback?error=" + error;
        // The stable code lets the UI offer the right next step (e.g. "reset your password") without
        // matching on message text. Only OAuth2 errors carry one; it is a short token, but encode anyway.
        if (exception instanceof OAuth2AuthenticationException oauth && oauth.getError() != null
                && oauth.getError().getErrorCode() != null) {
            target += "&code=" + URLEncoder.encode(oauth.getError().getErrorCode(), StandardCharsets.UTF_8);
        }
        response.sendRedirect(target);
    }
}
