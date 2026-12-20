package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * {@code GET /usernames/{username}}: does this username exist? Lets a "pick a username" screen check before
 * registration or a profile change. Public (callable before the caller has an account).
 *
 * <pre>
 *   200  taken: the body carries a few free suggestions
 *   404  free
 *   422  not a valid username
 * </pre>
 *
 * "Free" being a 404 means the endpoint tells a caller which names exist, as any sign-up form does; the default
 * implementation limits how fast one client can ask ({@code tsk.auth.rate-limit.username-check.*}, 30 a minute per
 * client IP by default) and answers 429 with a {@code Retry-After} header beyond that.
 */
@RequestMapping("/usernames")
public interface UsernameApi extends TskAuthApi {

    @GetMapping("/{username}")
    ResponseEntity<?> check(@PathVariable("username") String username, HttpServletRequest request);
}
