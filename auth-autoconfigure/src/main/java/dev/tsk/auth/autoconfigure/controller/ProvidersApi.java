package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * {@code GET /providers}: how can a person sign in here? Public, so a login or sign-up page can draw exactly the
 * buttons that work instead of hard-coding "Sign in with Google" and breaking when that provider is not set up.
 *
 * <pre>
 * 200 {
 *   "password": true,
 *   "providers": [
 *     { "id": "google", "name": "Google", "type": "oidc",
 *       "loginPath":  "/oauth2/authorization/google?intent=login",
 *       "signupPath": "/oauth2/authorization/google?intent=signup" }
 *   ]
 * }
 * </pre>
 *
 * The paths are relative to the API's own origin (they are Spring's browser-flow paths, outside the versioned base
 * path); send the browser there with a normal navigation, not a fetch. Only providers that are set up and switched on
 * are listed (see {@code idp.<id>.enabled}); which ones those are is decided at startup. The answer
 * is never cached, so a rolling restart that changes it shows up on the next request. Callers are limited per client IP
 * ({@code tsk.auth.rate-limit.providers.*}, 120 a minute by default): 429 with a {@code Retry-After} header beyond that.
 *
 * Replace the behaviour by registering a bean that implements this interface; the default
 * ({@link TskProvidersController}) backs off.
 */
@RequestMapping("/providers")
public interface ProvidersApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> list(HttpServletRequest request);
}
