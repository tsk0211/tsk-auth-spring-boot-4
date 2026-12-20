package dev.tsk.auth.autoconfigure.security.lock;

import dev.tsk.auth.autoconfigure.properties.AccountLockSettings;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.AuthNotificationPort.OtpChannel;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.SecureTokens;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Six-digit unlock codes. Only a hash of the code is kept, in the {@link AuthStateStore}, for
 * {@link AccountLockSettings#getCodeTtl()}; each new code replaces the last, and too many wrong tries throw it away.
 * Requests are counted per email address whether or not it has an account, so the limit says nothing about who does.
 */
public class TskAccountUnlock implements AccountUnlock {

    private static final Logger log = LoggerFactory.getLogger(TskAccountUnlock.class);
    static final String STATE_PREFIX = "account-unlock:";
    static final String REQUEST_PREFIX = "account-unlock-request:";
    private static final String HASH = "codeHash";
    private static final String TRIES = "wrongTries";

    private final UserStore userStore;
    private final AccountLock lock;
    private final AuthStateStore states;
    private final RateLimiter limiter;
    private final AuthNotificationPort notifier;   // null: no way to send mail
    private final AccountLockSettings settings;

    public TskAccountUnlock(UserStore userStore, AccountLock lock, AuthStateStore states, RateLimiter limiter,
                            AuthNotificationPort notifier, AccountLockSettings settings) {
        this.userStore = Objects.requireNonNull(userStore, "userStore");
        this.lock = Objects.requireNonNull(lock, "lock");
        this.states = Objects.requireNonNull(states, "states");
        this.limiter = Objects.requireNonNull(limiter, "limiter");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.notifier = notifier;
    }

    @Override
    public void sendCode(String email) {
        String address = normalise(email);
        if (address == null) return;
        if (!limiter.tryAcquire(REQUEST_PREFIX + address, settings.getRequestLimit(), settings.getRequestWindow()).allowed()) {
            return;
        }
        userStore.findByEmail(address).filter(u -> lock.isLocked(u.getId())).ifPresent(this::issue);
    }

    @Override
    public void sendCodeToUser(String userId) {
        if (userId == null) return;
        userStore.findById(userId).filter(u -> lock.isLocked(u.getId())).ifPresent(this::issue);
    }

    @Override
    public boolean confirm(String email, String code) {
        String address = normalise(email);
        if (address == null || code == null) return false;
        Optional<BaseUser> user = userStore.findByEmail(address);
        if (user.isEmpty()) return false;
        String key = STATE_PREFIX + user.get().getId();
        Optional<AuthState> found = states.get(key);
        if (found.isEmpty() || found.get().isExpired()) return false;
        AuthState state = found.get();

        boolean matches = MessageDigest.isEqual(
                hash(code.trim()).getBytes(StandardCharsets.UTF_8),
                String.valueOf(state.getMeta(HASH)).getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            countWrongTry(key, state);
            return false;
        }
        states.delete(key);
        return lock.unlock(user.get().getId());
    }

    private void issue(BaseUser user) {
        if (notifier == null || user.getEmail() == null) {
            log.warn("[tsk-auth] Account {} is locked but no mail sender is configured, so no unlock code was sent.",
                    user.getId());
            return;
        }
        String code = SecureTokens.newDigits(6);
        AuthState state = new AuthState();
        state.setId(STATE_PREFIX + user.getId());
        state.setUserId(user.getId());
        state.setExpiresAt(Instant.now().plus(settings.getCodeTtl()));
        state.putMeta(HASH, hash(code));
        state.putMeta(TRIES, "0");
        states.put(state.getId(), state, settings.getCodeTtl());
        notifier.sendOtp(user.getEmail(), code, OtpChannel.EMAIL);
    }

    private void countWrongTry(String key, AuthState state) {
        int tries = parse(state.getMeta(TRIES)) + 1;
        if (tries >= settings.getMaxCodeAttempts()) {
            states.delete(key);
            return;
        }
        state.putMeta(TRIES, String.valueOf(tries));
        Duration left = Duration.between(Instant.now(), state.getExpiresAt());
        if (left.isNegative() || left.isZero()) {
            states.delete(key);
        } else {
            states.put(key, state, left);
        }
    }

    private static int parse(String value) {
        try {
            return value == null ? 0 : Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String normalise(String email) {
        if (email == null || email.isBlank()) return null;
        return email.trim().toLowerCase(Locale.ROOT);
    }

    static String hash(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
