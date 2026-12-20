package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.registration.RegistrationService;
import dev.tsk.auth.core.model.BaseUser;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.util.Map;

/** Default {@link RegistrationApi}: delegates to {@link RegistrationService}. */
@RestController
public class TskRegistrationController implements RegistrationApi {

    private final RegistrationService registrationService;

    public TskRegistrationController(RegistrationService registrationService) {
        this.registrationService = registrationService;
    }

    // Optional: sign-ups per client address. Null limiter, or a limit of 0 = no limit.
    private dev.tsk.auth.core.port.RateLimiter limiter;
    private dev.tsk.auth.autoconfigure.security.ClientIpExtractor ipExtractor;
    private int maxPerIp;
    private java.time.Duration window = java.time.Duration.ofHours(1);

    private dev.tsk.auth.core.port.AuthEventPublisher events;

    public void setEventPublisher(dev.tsk.auth.core.port.AuthEventPublisher events) { this.events = events; }

    public void setRateLimit(dev.tsk.auth.core.port.RateLimiter limiter,
                             dev.tsk.auth.autoconfigure.security.ClientIpExtractor ipExtractor,
                             int maxPerIp, java.time.Duration window) {
        this.limiter = limiter;
        this.ipExtractor = ipExtractor;
        this.maxPerIp = maxPerIp;
        if (window != null) this.window = window;
    }

    @Override
    public ResponseEntity<?> register(RegisterRequest req, jakarta.servlet.http.HttpServletRequest request) {
        if (limiter != null && ipExtractor != null && maxPerIp > 0) {
            dev.tsk.auth.core.port.RateLimiter.Decision decision =
                    limiter.tryAcquire("signup:" + ipExtractor.extract(request), maxPerIp, window);
            if (!decision.allowed()) {
                dev.tsk.auth.autoconfigure.event.EventPublishing.publish(events, ipExtractor, request,
                        dev.tsk.auth.core.port.AuthEventPublisher.EventType.RATE_LIMITED, null, "local", false,
                        Map.of("limit", "sign-up", "retryAfterSeconds", String.valueOf(decision.retryAfter().toSeconds())));
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .header("Retry-After", String.valueOf(Math.max(1, decision.retryAfter().toSeconds())))
                        .body(Map.of("success", false, "message", "Too many sign-ups from this address. Try again later."));
            }
        }
        BaseUser user = registrationService.register(
                req.getEmail(),
                req.getUsername(),
                req.getPassword(),
                req.getPhone(),
                req.getCustomFields());

        java.net.URI location = ServletUriComponentsBuilder.fromRequestUri(request)
                .path("/{id}").buildAndExpand(user.getId()).toUri();
        return ResponseEntity.created(location).body(Map.of(
                "userId",   user.getId(),
                "email",    user.getEmail(),
                "username", user.getUsername() != null ? user.getUsername() : "",
                "message",  "Registration successful. You can now sign in."
        ));
    }

    @ExceptionHandler(dev.tsk.auth.autoconfigure.user.UserFieldException.class)
    public ResponseEntity<?> handleCustomFields(dev.tsk.auth.autoconfigure.user.UserFieldException ex) {
        return ResponseEntity.badRequest().body(ex.body());
    }

    @ExceptionHandler(RegistrationService.InvalidRegistrationException.class)
    public ResponseEntity<?> handleInvalid(RegistrationService.InvalidRegistrationException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("success", false, "message", ex.getMessage()));
    }

    /** Two sign-ups for the same email or username at once: both pass the existence check, the second hits the unique key. */
    @ExceptionHandler(org.springframework.dao.DataIntegrityViolationException.class)
    public ResponseEntity<?> handleRace(org.springframework.dao.DataIntegrityViolationException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(Map.of("success", false, "message", "Email or username is already registered"));
    }

    @ExceptionHandler(RegistrationService.RegistrationException.class)
    public ResponseEntity<?> handleRegistration(RegistrationService.RegistrationException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("success", false, "message", ex.getMessage()));
    }
}
