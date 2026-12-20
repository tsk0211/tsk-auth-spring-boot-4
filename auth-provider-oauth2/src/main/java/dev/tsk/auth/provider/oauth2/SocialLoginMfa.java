package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * The second-factor step of a social login. OAuth2 is only the primary factor, so a user with MFA is parked at
 * MFA_PENDING and sent to the frontend's MFA page, where {@code POST /sessions/{loginId}/factors} finishes the login,
 * the same as for a password login.
 */
final class SocialLoginMfa {

    private static final Logger log = LoggerFactory.getLogger(OAuth2SuccessHandler.class);

    /** Matches AuthOrchestrator.STATE_TTL — the two must agree since they share AuthStateStore. */
    private static final Duration STATE_TTL = Duration.ofMinutes(10);

    private final FactorService      factorService;      // nullable
    private final AuthStateStore     authStateStore;
    private final AuthEventPublisher eventPublisher;
    private final String             redirectBaseUrl;

    SocialLoginMfa(FactorService factorService, AuthStateStore authStateStore, AuthEventPublisher eventPublisher,
                   String redirectBaseUrl) {
        this.factorService   = factorService;
        this.authStateStore  = authStateStore;
        this.eventPublisher  = eventPublisher;
        this.redirectBaseUrl = redirectBaseUrl;
    }

    /**
     * Parks the login at MFA_PENDING instead of minting tokens — mirrors
     * AuthOrchestrator's own primary-verified-but-MFA-required branch so the existing
     * POST /sessions/{loginId}/factors endpoint (and the frontend's login-page MFA step) can finish it.
     */
    void begin(BaseUser user, String ipAddress, String deviceInfo, IdAssigner ids,
               HttpServletResponse response) throws IOException {
        List<Factor> active = factorService == null ? List.of() : factorService.activeFactors(user.getId());
        Factor chosen = factorService == null ? null : factorService.defaultFactor(active).orElse(null);
        if (chosen == null) {
            // Flagged for MFA but nothing to verify against: refuse rather than let the login through.
            response.sendRedirect(redirectBaseUrl + "/auth/mfa?error=unavailable");
            return;
        }
        String mfaType = chosen.getType();

        AuthState state = new AuthState();
        ids.assign(state);
        String stateId = state.getId();
        state.setUserId(user.getId());
        state.setPrimaryType("OAUTH2");
        state.setPrimaryVerified(true);
        state.setStep(AuthState.Step.MFA_PENDING);
        state.setMfaType(mfaType);
        state.setIpAddress(ipAddress);
        state.putMeta("deviceInfo", deviceInfo);
        state.setExpiresAt(Instant.now().plus(STATE_TTL));
        authStateStore.put(stateId, state, STATE_TTL);

        // A challenge that fails to send must not block the login page; the user can ask for another factor.
        try {
            factorService.challenge(user, chosen, stateId);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth] {} challenge for user {} failed: {}", mfaType, user.getId(), e.toString());
        }

        eventPublisher.publish(AuthEvent.of(EventType.MFA_CHALLENGE_ISSUED,
                user.getId(), mfaType, ipAddress, deviceInfo, true));

        response.sendRedirect(redirectBaseUrl + "/auth/mfa"
                + "?stateId=" + URLEncoder.encode(stateId, StandardCharsets.UTF_8)
                + "&mfaType=" + URLEncoder.encode(mfaType, StandardCharsets.UTF_8));
    }
}
