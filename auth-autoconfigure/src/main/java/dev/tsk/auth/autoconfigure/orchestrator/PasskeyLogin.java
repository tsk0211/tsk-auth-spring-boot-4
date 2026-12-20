package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.PasskeyLoginProvider;

import java.time.Instant;
import java.util.Optional;

/** Sign-in with a passkey alone: no username, the account is known only once the passkey answers. */
final class PasskeyLogin {

    private static final String PASSKEY_REQUEST = "passkeyRequest";

    private final AuthStateStore authStateStore;
    private final UserStore userStore;
    private final LoginGuard guard;
    private final LoginRules rules;
    private final TokenIssuer tokens;
    private final AfterCommitEvents events;
    private IdAssigner ids = IdAssigner.withDefaults();
    /** Null unless {@code tsk.auth.providers.mfa.webauthn.passkey-login.enabled=true}. */
    private PasskeyLoginProvider passkeys;

    PasskeyLogin(AuthStateStore authStateStore, UserStore userStore, LoginGuard guard, LoginRules rules,
                 TokenIssuer tokens, AfterCommitEvents events) {
        this.authStateStore = authStateStore;
        this.userStore = userStore;
        this.guard = guard;
        this.rules = rules;
        this.tokens = tokens;
        this.events = events;
    }

    void setIds(IdAssigner ids) { this.ids = ids; }

    void setProvider(PasskeyLoginProvider passkeys) { this.passkeys = passkeys; }

    static boolean isPasskeyLogin(AuthState state) {
        return PasskeyLoginProvider.TYPE.equals(state.getPrimaryType());
    }

    /**
     * Starts a login whose account is unknown until the passkey answers. The assertion request stays on the server
     * with the login; the client gets only the browser options.
     *
     * @return empty when passkey sign-in is not enabled
     */
    Optional<AuthOrchestrator.PasskeyLoginStart> start() {
        if (passkeys == null) return Optional.empty();
        PasskeyLoginProvider.Challenge challenge = passkeys.start();
        AuthState state = new AuthState();
        ids.assign(state);
        state.setPrimaryType(PasskeyLoginProvider.TYPE);
        state.putMeta(PASSKEY_REQUEST, challenge.request());
        state.setExpiresAt(Instant.now().plus(PrimaryLogin.STATE_TTL));
        authStateStore.put(state.getId(), state, PrimaryLogin.STATE_TTL);
        return Optional.of(new AuthOrchestrator.PasskeyLoginStart(state.getId(), challenge.publicKey()));
    }

    /**
     * The passkey answered. The login is spent before anything is checked, so one request is answered at most once.
     * A passkey registered for sign-in requires the person's fingerprint, face or PIN, so it stands for both factors
     * and no second factor is asked. Every failure reads the same, whether the passkey is unknown, the account
     * inactive or the signature wrong.
     */
    Object verify(AuthState state, String assertion, String ipAddress, String deviceInfo, boolean rememberMe) {
        authStateStore.delete(state.getId());
        String type = PasskeyLoginProvider.TYPE;
        String ipKey = LoginGuard.attemptKey(ipAddress, null);
        if (guard.isLocked(ipKey)) {
            return AuthStepResult.failed(PrimaryLogin.LOCKED);
        }
        BaseUser user = passkeys == null ? null
                : passkeys.finish(state.getMeta(PASSKEY_REQUEST), assertion)
                        .flatMap(userStore::findById).filter(BaseUser::isActive).orElse(null);
        if (user == null) {
            guard.recordFailure(ipKey, null);
            events.publish(AuthEvent.of(EventType.LOGIN_FAILURE, null, type, ipAddress, null, false));
            return AuthStepResult.failed("Invalid credentials");
        }

        String blocked = rules.blockedReason(user, type, ipAddress);
        if (blocked != null) return AuthStepResult.failed(blocked);

        Object issued = tokens.issue(user, ipAddress, deviceInfo, rememberMe);
        guard.recordSuccess(ipKey);
        events.publishAfterCommit(AuthEvent.of(EventType.LOGIN_SUCCESS, user.getId(), type, ipAddress, null, true));
        return issued;
    }
}
