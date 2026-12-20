package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.UserStore;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** The second step of a login: choosing and challenging a factor, then checking the code. */
final class MfaFlow {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthOrchestrator.class);

    private final AuthStateStore authStateStore;
    private final UserStore userStore;
    private final LoginGuard guard;
    private final LoginRules rules;
    private final TokenIssuer tokens;
    private final AfterCommitEvents events;
    /** Second factors; null when no factor store is configured, in which case a user flagged for MFA cannot log in. */
    private FactorService factorService;

    MfaFlow(AuthStateStore authStateStore, UserStore userStore, LoginGuard guard, LoginRules rules,
            TokenIssuer tokens, AfterCommitEvents events) {
        this.authStateStore = authStateStore;
        this.userStore = userStore;
        this.guard = guard;
        this.rules = rules;
        this.tokens = tokens;
        this.events = events;
    }

    void setFactorService(FactorService factorService) { this.factorService = factorService; }

    /**
     * Primary auth is done and the user has second factors: park the state at MFA_PENDING, challenge the
     * default factor (or the first of {@code requestedType}), and tell the client which factors it can use.
     * Fails closed when the user is flagged for MFA but has no usable active factor.
     */
    AuthStepResult start(AuthState state, BaseUser user, String requestedType) {
        if (factorService == null) return AuthStepResult.failed("Second factor unavailable");
        List<Factor> active = factorService.activeFactors(user.getId());
        Factor chosen = null;
        if (requestedType != null) {
            chosen = active.stream().filter(f -> requestedType.equalsIgnoreCase(f.getType())).findFirst().orElse(null);
        }
        if (chosen == null) chosen = factorService.defaultFactor(active).orElse(null);
        if (chosen == null) {
            log.warn("[tsk-auth] user {} is flagged for MFA but has no active factor — refusing login", user.getId());
            return AuthStepResult.failed("Second factor unavailable. Contact support.");
        }

        state.setStep(AuthState.Step.MFA_PENDING);
        state.setPrimaryVerified(true);
        state.setMfaType(chosen.getType());
        authStateStore.put(state.getId(), state, PrimaryLogin.STATE_TTL);

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("factors", factorViews(active));
        details.put("factorId", chosen.getId());
        details.putAll(issueChallenge(user, chosen, state));
        return AuthStepResult.mfaRequired(user.getId(), state.getId(), chosen.getType(), details);
    }

    /**
     * The second step of a login, with the account's active factors. The first factor is already proven, so whoever
     * holds this login id saw the same list in the MFA answer; listing it again lets a client that arrives without
     * that answer (a social sign-in redirect carries only the login id) offer every factor. Sends nothing, so
     * polling stays free.
     */
    AuthStepResult status(String loginId, AuthState state) {
        if (factorService == null || state.getUserId() == null) {
            return AuthStepResult.mfaRequired(null, loginId, state.getMfaType());
        }
        List<Factor> active = factorService.activeFactors(state.getUserId());
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("factors", factorViews(active));
        active.stream().filter(f -> f.getType().equalsIgnoreCase(String.valueOf(state.getMfaType()))).findFirst()
                .ifPresent(f -> details.put("factorId", f.getId()));
        return AuthStepResult.mfaRequired(null, loginId, state.getMfaType(), details);
    }

    /**
     * Challenges a specific factor of the user mid-login (to switch from the default factor to, say, the
     * email code). Only valid once primary auth is verified; the factor must be the user's own and active.
     */
    AuthStepResult challenge(String stateId, String factorId) {
        Optional<AuthState> stateOpt = authStateStore.get(stateId);
        if (stateOpt.isEmpty() || stateOpt.get().isExpired()) {
            return AuthStepResult.gone();
        }
        AuthState state = stateOpt.get();
        if (!AuthState.Step.MFA_PENDING.equals(state.getStep()) || !state.isPrimaryVerified()) {
            return AuthStepResult.failed("Primary authentication not completed");
        }
        if (factorService == null) return AuthStepResult.failed("Second factor unavailable");
        BaseUser user = userStore.findById(state.getUserId()).orElse(null);
        if (user == null) return AuthStepResult.failed("User not found");

        Factor factor = factorService.activeFactors(user.getId()).stream()
                .filter(f -> f.getId().equals(factorId)).findFirst().orElse(null);
        if (factor == null) return AuthStepResult.failed("Unknown factor");

        Map<String, Object> details = new LinkedHashMap<>(issueChallenge(user, factor, state));
        details.put("factorId", factor.getId());
        return AuthStepResult.mfaRequired(user.getId(), stateId, factor.getType(), details);
    }

    /**
     * @param mfaType  optional: limit the check to factors of this type
     * @param factorId optional: limit the check to this one factor
     *                 (with neither, every active factor and the backup codes are tried)
     */
    Object verify(String stateId, String mfaType, String factorId, String code) {
        Optional<AuthState> stateOpt = authStateStore.get(stateId);
        if (stateOpt.isEmpty() || stateOpt.get().isExpired()) {
            return AuthStepResult.gone();
        }

        AuthState state = stateOpt.get();
        if (!AuthState.Step.MFA_PENDING.equals(state.getStep()) || !state.isPrimaryVerified()) {
            return AuthStepResult.failed("Primary authentication not completed");
        }

        String attemptKey = LoginGuard.attemptKey(state.getIpAddress(), state.getUserId());
        if (guard.isLocked(attemptKey)) {
            events.publish(AuthEvent.of(EventType.ACCOUNT_LOCKED,
                    state.getUserId(), mfaType, state.getIpAddress(), null, false));
            return AuthStepResult.failed(PrimaryLogin.LOCKED);
        }

        if (guard.accountLocked(state.getUserId())) {
            return AuthStepResult.failed(PrimaryLogin.ACCOUNT_LOCKED);
        }
        if (guard.accountThrottled(state.getUserId(), state.getIpAddress())) {
            return AuthStepResult.failed(PrimaryLogin.THROTTLED);
        }

        BaseUser user = userStore.findById(state.getUserId()).orElse(null);
        if (user == null) return AuthStepResult.failed("User not found");

        if (factorService == null) return AuthStepResult.failed("Second factor unavailable");
        String type = mfaType != null ? mfaType : state.getMfaType();

        boolean verified = factorService.verify(user, type, factorId, code, stateId);
        if (!verified) {
            guard.recordFailure(attemptKey, state.getUserId());
            events.publish(AuthEvent.of(EventType.MFA_FAILURE,
                    state.getUserId(), type, state.getIpAddress(), null, false));
            return AuthStepResult.failed("Invalid MFA code");
        }

        String loginBlockedReason = rules.blockedReason(user, type, state.getIpAddress());
        if (loginBlockedReason != null) {
            return AuthStepResult.failed(loginBlockedReason);
        }

        AuthTokenPair pair = tokens.issue(user, state.getIpAddress(), state.getMeta("deviceInfo"),
                Boolean.parseBoolean(state.getMeta("rememberMe")));
        authStateStore.delete(stateId);

        guard.recordSuccess(attemptKey);
        events.publishAfterCommit(AuthEvent.of(EventType.MFA_SUCCESS,
                user.getId(), type, state.getIpAddress(), null, true));
        return pair;
    }

    private Map<String, Object> issueChallenge(BaseUser user, Factor factor, AuthState state) {
        Map<String, Object> challenge;
        try {
            challenge = factorService.challenge(user, factor, state.getId());
        } catch (RuntimeException e) {
            // A failed send must not reveal anything or block the other factors; the user can pick another.
            log.warn("[tsk-auth] issuing {} challenge for user {} failed: {}", factor.getType(), user.getId(), e.toString());
            challenge = Map.of();
        }
        if (Boolean.TRUE.equals(challenge.get("limited"))) {
            // the per-user cap on SMS / email codes was reached: nothing was sent, and that is worth knowing
            events.publish(AuthEvent.of(EventType.RATE_LIMITED, state.getUserId(), factor.getType(), null, null, false,
                    Map.of("limit", "mfa-send", "during", "sign-in")));
        } else {
            events.publish(AuthEvent.of(EventType.MFA_CHALLENGE_ISSUED,
                    state.getUserId(), factor.getType(), null, null, true));
        }
        return challenge.isEmpty() ? Map.of() : Map.of("challenge", challenge);
    }

    private static List<Map<String, Object>> factorViews(List<Factor> active) {
        List<Map<String, Object>> views = new ArrayList<>();
        for (Factor f : active) {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("id", f.getId());
            v.put("type", f.getType());
            if (f.getLabel() != null) v.put("label", f.getLabel());
            views.add(v);
        }
        return views;
    }
}
