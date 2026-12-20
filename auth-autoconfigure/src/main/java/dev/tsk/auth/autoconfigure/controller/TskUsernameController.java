package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.port.UserStore;
import java.time.Duration;
import org.springframework.http.HttpHeaders;
import jakarta.servlet.http.HttpServletRequest;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.util.UsernamePolicy;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;

/** Default {@link UsernameApi}. */
@RestController
public class TskUsernameController implements UsernameApi {

    private static final int SUGGESTION_COUNT = 3;
    private static final int CANDIDATE_COUNT = 10;

    private final UserStore userStore;
    private final RateLimiter rateLimiter;
    private final ClientIpExtractor ipExtractor;
    private final int requests;
    private final Duration window;

    /**
     * @param requests checks allowed per {@code window} per client; 0 or less switches the limit off
     */
    public TskUsernameController(UserStore userStore, RateLimiter rateLimiter, ClientIpExtractor ipExtractor,
                                     int requests, Duration window) {
        this.userStore = userStore;
        this.rateLimiter = rateLimiter;
        this.ipExtractor = ipExtractor;
        this.requests = requests;
        this.window = window;
    }

    @Override
    public ResponseEntity<?> check(String username, HttpServletRequest request) {
        // Counted before anything else, valid name or not: a probe is a probe either way.
        if (requests > 0) {
            RateLimiter.Decision decision = rateLimiter.tryAcquire("username-check:" + ipExtractor.extract(request), requests, window);
            if (!decision.allowed()) {
                long seconds = Math.max(1, decision.retryAfter().toSeconds());
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .header(HttpHeaders.RETRY_AFTER, String.valueOf(seconds))
                        .body(Map.of("message", "Too many username checks. Try again shortly.", "retryAfterSeconds", seconds));
            }
        }
        String trimmed = username.trim();

        if (!UsernamePolicy.isValid(trimmed)) {
            return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(Map.of(
                    "message", "Username must be 3-30 characters and contain only letters, numbers, underscores, or dots"));
        }

        // One round trip: check the requested name and its candidate suggestions together,
        // instead of a query per candidate — matters once traffic makes that loop expensive.
        List<String> candidates = generateCandidates(trimmed);
        List<String> lookup = new ArrayList<>(candidates.size() + 1);
        lookup.add(trimmed);
        lookup.addAll(candidates);

        Set<String> existing = userStore.findExistingUsernames(lookup);

        if (!existing.contains(trimmed.toLowerCase(java.util.Locale.ROOT))) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }

        List<String> suggestions = candidates.stream()
                .filter(c -> !existing.contains(c.toLowerCase(java.util.Locale.ROOT)))
                .limit(SUGGESTION_COUNT)
                .toList();

        return ResponseEntity.ok(Map.of("username", trimmed, "suggestions", suggestions));
    }

    // Random numeric suffix per candidate; LinkedHashSet dedupes in-memory, no DB calls here.
    private List<String> generateCandidates(String base) {
        Set<String> candidates = new LinkedHashSet<>();
        while (candidates.size() < CANDIDATE_COUNT) {
            String suffix = String.valueOf(ThreadLocalRandom.current().nextInt(10, 10_000));
            int maxBaseLength = UsernamePolicy.MAX_LENGTH - suffix.length();
            String truncatedBase = base.length() > maxBaseLength ? base.substring(0, maxBaseLength) : base;
            candidates.add(truncatedBase + suffix);
        }
        return new ArrayList<>(candidates);
    }
}
