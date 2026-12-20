package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.ExternalProvider;
import dev.tsk.auth.core.port.ProviderCatalog;
import dev.tsk.auth.core.port.RateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/** Default {@link ProvidersApi}. */
@RestController
public class TskProvidersController implements ProvidersApi {

    private final ProviderCatalog catalog;      // null when no OAuth2 module is on the classpath
    private final boolean passwordEnabled;
    private final RateLimiter rateLimiter;
    private final ClientIpExtractor ipExtractor;
    private final int requests;
    private final Duration window;
    /** Gives the second-factor types an account can enrol; yields {@code null} when no MFA module is present. */
    private Supplier<FactorService> factorService = () -> null;

    /**
     * @param catalog  may be {@code null}: then no external provider is offered
     * @param requests calls allowed per {@code window} per client; 0 or less switches the limit off
     */
    public TskProvidersController(ProviderCatalog catalog, boolean passwordEnabled, RateLimiter rateLimiter,
                                      ClientIpExtractor ipExtractor, int requests, Duration window) {
        this.catalog = catalog;
        this.passwordEnabled = passwordEnabled;
        this.rateLimiter = rateLimiter;
        this.ipExtractor = ipExtractor;
        this.requests = requests;
        this.window = window;
    }

    public void setFactorService(Supplier<FactorService> factorService) {
        this.factorService = factorService != null ? factorService : () -> null;
    }

    @Override
    public ResponseEntity<?> list(HttpServletRequest request) {
        if (requests > 0) {
            RateLimiter.Decision decision = rateLimiter.tryAcquire("providers:" + ipExtractor.extract(request), requests, window);
            if (!decision.allowed()) {
                long seconds = Math.max(1, decision.retryAfter().toSeconds());
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .header(HttpHeaders.RETRY_AFTER, String.valueOf(seconds))
                        .body(Map.of("message", "Too many requests. Try again shortly.", "retryAfterSeconds", seconds));
            }
        }
        List<Map<String, Object>> providers = (catalog == null ? List.<ExternalProvider>of() : catalog.live()).stream()
                .map(TskProvidersController::describe).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("password", passwordEnabled);
        body.put("providers", providers);
        FactorService factors = factorService.get();
        body.put("factorTypes", factors == null ? List.of() : factors.supportedTypes().stream().sorted().toList());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static Map<String, Object> describe(ExternalProvider p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.id());
        m.put("name", p.name());
        m.put("type", p.type());
        m.put("loginPath", "/oauth2/authorization/" + p.id() + "?intent=login");
        m.put("signupPath", "/oauth2/authorization/" + p.id() + "?intent=signup");
        return m;
    }
}
