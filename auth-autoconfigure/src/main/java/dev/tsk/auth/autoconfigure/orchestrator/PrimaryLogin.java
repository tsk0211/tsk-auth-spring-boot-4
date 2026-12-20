package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/** The first step of a login: starting it (identify) and checking the primary credential (verify). */
final class PrimaryLogin {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthOrchestrator.class);

    static final Duration STATE_TTL = Duration.ofMinutes(10);
    static final String LOCKED = "Too many failed attempts. Try again in 15 minutes.";
    static final String THROTTLED = "Too many failed attempts. Try again later.";
    static final String ACCOUNT_LOCKED = "This account is locked after too many failed sign-ins. "
            + "Enter the code we emailed you to unlock it.";

    /** A hash of nothing in particular, made with the shared encoder: checking against it costs what a real check costs. */
    private final String decoyHash;
    private final PasswordEncoder decoyEncoder;
    private final PasskeyLogin passkeys;

    private final Map<String, AuthProvider> authProviders;
    private final AuthStateStore authStateStore;
    private final UserStore userStore;
    private final LoginGuard guard;
    private final LoginRules rules;
    private final MfaFlow mfa;
    private final TokenIssuer tokens;
    private final AfterCommitEvents events;
    private IdAssigner ids = IdAssigner.withDefaults();

    @SuppressWarnings("java:S107") // one collaborator per step of the login
    PrimaryLogin(Map<String, AuthProvider> authProviders, AuthStateStore authStateStore, UserStore userStore,
                 LoginGuard guard, LoginRules rules, MfaFlow mfa, TokenIssuer tokens, AfterCommitEvents events,
                 PasskeyLogin passkeys, PasswordEncoder passwordEncoder) {
        this.decoyEncoder = java.util.Objects.requireNonNull(passwordEncoder, "passwordEncoder");
        this.decoyHash = passwordEncoder.encode("decoy-" + System.nanoTime());
        this.passkeys = passkeys;
        this.authProviders = authProviders;
        this.authStateStore = authStateStore;
        this.userStore = userStore;
        this.guard = guard;
        this.rules = rules;
        this.mfa = mfa;
        this.tokens = tokens;
        this.events = events;
    }

    void setIds(IdAssigner ids) { this.ids = ids; }

    AuthStepResult identify(String identifier, String preferredType) {
        Optional<BaseUser> userOpt = userStore.findByEmail(identifier);
        if (userOpt.isEmpty()) {
            userOpt = userStore.findByUsername(identifier);
        }
        // Starting a login must look the same whether or not the account exists (or is usable): otherwise this
        // endpoint is a lookup for who has an account. An unknown or inactive account gets a decoy login with no
        // user, which accepts submissions and fails them exactly as wrong credentials do (see verify()).
        // A locked account is real to its owner, who should hear that it is locked rather than see wrong-password replies.
        BaseUser user = userOpt.filter(u -> u.isActive() || guard.accountLocked(u.getId())).orElse(null);

        // Which primary type to authenticate with is the client's choice (login UI always offers
        // both PASSWORD and PIN), never something this endpoint infers or reveals: whether the account
        // actually has that type configured stays server-side, checked only when the factor is submitted
        // by the provider itself, which fails generically either way.
        String resolvedType = resolveProviderType(preferredType);
        AuthProvider provider = authProviders.get(resolvedType);
        if (provider == null) {
            return AuthStepResult.failed("No auth provider available for type: " + resolvedType);
        }

        AuthState state = new AuthState();
        ids.assign(state);
        String stateId = state.getId();
        state.setUserId(user != null ? user.getId() : null);
        state.setPrimaryType(resolvedType);
        state.setExpiresAt(Instant.now().plus(STATE_TTL));
        authStateStore.put(stateId, state, STATE_TTL);

        return AuthStepResult.pending(stateId, resolvedType);
    }

    /**
     * A submission against a decoy login (unknown or inactive account): spend the time a real check would, count
     * the failure against the caller's address, and answer with the same words as wrong credentials.
     */
    private AuthStepResult failDecoy(String credential, String ipAddress) {
        decoyEncoder.matches(credential == null ? "" : credential, decoyHash);
        guard.recordFailure(LoginGuard.attemptKey(ipAddress, null), null);
        return AuthStepResult.failed("Invalid credentials");
    }

    Object verify(String stateId, String credential, String ipAddress, String deviceInfo, boolean rememberMe) {
        Optional<AuthState> stateOpt = authStateStore.get(stateId);
        if (stateOpt.isEmpty() || stateOpt.get().isExpired()) {
            return AuthStepResult.gone();
        }

        AuthState state = stateOpt.get();
        if (PasskeyLogin.isPasskeyLogin(state)) {
            return passkeys.verify(state, credential, ipAddress, deviceInfo, rememberMe);
        }
        state.setIpAddress(ipAddress);
        state.putMeta("deviceInfo", deviceInfo);
        state.putMeta("rememberMe", String.valueOf(rememberMe));

        String attemptKey = LoginGuard.attemptKey(ipAddress, state.getUserId());
        // C-4 fix: pin provider type from state — ignore any client-supplied authType.
        // Resolved here (before the lock check) so the event also carries the correct type.
        String providerType = state.getPrimaryType();

        // A decoy login (no such account): same lock rule, same wording, same time as a real wrong credential.
        if (state.getUserId() == null) {
            return guard.isLocked(attemptKey) ? AuthStepResult.failed(LOCKED) : failDecoy(credential, ipAddress);
        }

        AuthStepResult refused = refuseIfLocked(state, attemptKey, providerType, ipAddress);
        if (refused != null) return refused;

        if (!AuthState.Step.PRIMARY.equals(state.getStep())) {
            return AuthStepResult.failed("State is not in PRIMARY step");
        }
        AuthProvider provider = authProviders.get(providerType);
        if (provider == null) {
            return AuthStepResult.failed("Unknown auth type: " + providerType);
        }

        AuthStepResult result = provider.authenticate(state, buildCredentialMap(providerType, credential));

        if (result.isFailed()) {
            guard.recordFailure(attemptKey, state.getUserId());
            events.publish(AuthEvent.of(EventType.LOGIN_FAILURE,
                    state.getUserId(), providerType, ipAddress, null, false));
            return result;
        }

        if (result.isMfaRequired()) {
            BaseUser user = userStore.findById(state.getUserId()).orElse(null);
            if (user == null) return AuthStepResult.failed("User not found");
            String blocked = rules.beforeMfa(user, providerType, ipAddress);
            if (blocked != null) return AuthStepResult.failed(blocked);
            // The provider asked for MFA (and maybe a type); the user's own active factors decide the rest.
            return mfa.start(state, user, result.getMfaType());
        }

        // C-5 fix: cross-check the provider's returned userId against the state to guard
        // against a buggy custom provider that returns the wrong user on success.
        if (result.getUserId() != null && !result.getUserId().equals(state.getUserId())) {
            log.error("[tsk-auth] Provider returned userId={} but state.userId={} — rejecting to prevent user confusion",
                    result.getUserId(), state.getUserId());
            return AuthStepResult.failed("Authentication error");
        }

        BaseUser user = userStore.findById(state.getUserId()).orElse(null);
        if (user == null) return AuthStepResult.failed("User not found");

        if (user.isMfaEnabled()) {
            String blocked = rules.beforeMfa(user, providerType, ipAddress);
            if (blocked != null) return AuthStepResult.failed(blocked);
            return mfa.start(state, user, null);
        }

        // Subscription check (if enabled) + baseline concurrent-session cap (always enforced)
        String loginBlockedReason = rules.blockedReason(user, providerType, ipAddress);
        if (loginBlockedReason != null) {
            return AuthStepResult.failed(loginBlockedReason);
        }

        AuthTokenPair pair = tokens.issue(user, ipAddress, state.getMeta("deviceInfo"),
                Boolean.parseBoolean(state.getMeta("rememberMe")));
        authStateStore.delete(stateId);

        guard.recordSuccess(attemptKey);
        events.publishAfterCommit(AuthEvent.of(EventType.LOGIN_SUCCESS,
                user.getId(), providerType, ipAddress, null, true));
        return pair;
    }

    /** The full account lock, the address lockout and the account backoff, for a real account. Null when none applies. */
    private AuthStepResult refuseIfLocked(AuthState state, String attemptKey, String providerType, String ipAddress) {
        if (guard.accountLocked(state.getUserId())) {
            return AuthStepResult.failed(ACCOUNT_LOCKED);
        }
        if (guard.isLocked(attemptKey)) {
            events.publish(AuthEvent.of(EventType.ACCOUNT_LOCKED,
                    state.getUserId(), providerType, ipAddress, null, false));
            return AuthStepResult.failed(LOCKED);
        }
        if (guard.accountThrottled(state.getUserId(), ipAddress)) {
            events.publish(AuthEvent.of(EventType.ACCOUNT_LOCKED,
                    state.getUserId(), providerType, ipAddress, null, false));
            return AuthStepResult.failed(THROTTLED);
        }
        return null;
    }

    /** No explicit preference from the client: PASSWORD is the historical default. The login UI
     *  always sends an explicit choice (PASSWORD or PIN) once a user picks a tab, so this fallback
     *  only matters for callers that skip that choice (e.g. API clients). */
    private static String resolveProviderType(String preferredType) {
        if (preferredType != null && !preferredType.isBlank()) return preferredType.toUpperCase(Locale.ROOT);
        return "PASSWORD";
    }

    private static Map<String, String> buildCredentialMap(String providerType, String credential) {
        Map<String, String> map = new HashMap<>();
        map.put("credential", credential);
        switch (providerType != null ? providerType.toUpperCase(Locale.ROOT) : "") {
            case "PASSWORD" -> map.put("password", credential);
            case "PIN"      -> map.put("pin",      credential);
            default         -> { /* other providers read "credential" */ }
        }
        return map;
    }
}
