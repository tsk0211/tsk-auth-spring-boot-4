package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.MfaProvider;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Everything about a user's second factors that is not a provider's own business: enrolling (begin,
 * confirm), listing, removing, picking the factor to challenge at login, and checking an answer against
 * the user's factors with the shared backup codes as the last resort. Providers only fill and judge
 * individual {@link Factor} records.
 *
 * <p>{@code BaseUser.mfaEnabled} / {@code mfaType} are kept as a denormalised summary of "has an ACTIVE
 * factor"; this class is the only writer, so they cannot drift.
 */
public class FactorService {

    /** A pending factor must be confirmed within this long, or it is discarded. */
    public static final Duration PENDING_TTL = Duration.ofMinutes(15);

    /** Which factor login challenges first: ones that need nothing sent come before ones that send. */
    private static final List<String> PREFERENCE = List.of("TOTP", "WEBAUTHN", "EMAIL", "SMS");

    public record Started(Factor factor, Map<String, Object> setup) {}

    /** {@code backupCodes} is non-null only when this confirmation created the account's code set. */
    public record Confirmed(Factor factor, List<String> backupCodes) {}

    private final FactorStore factors;
    private final UserStore users;
    private final CredentialStore credentials;
    private final BackupCodes backupCodes;
    private final Map<String, MfaProvider> providers;
    private final Clock clock;

    /** Shared id assigner; the auto-configuration replaces the default with the configured bean. */
    private IdAssigner ids = IdAssigner.withDefaults();

    public void setIds(IdAssigner ids) { this.ids = ids; }

    public FactorService(FactorStore factors, UserStore users, CredentialStore credentials,
                         BackupCodes backupCodes, List<MfaProvider> providers) {
        this(factors, users, credentials, backupCodes, providers, Clock.systemUTC());
    }

    public FactorService(FactorStore factors, UserStore users, CredentialStore credentials,
                         BackupCodes backupCodes, List<MfaProvider> providers, Clock clock) {
        this.factors     = factors;
        this.users       = users;
        this.credentials = credentials;
        this.backupCodes = backupCodes;
        this.providers   = providers.stream().collect(Collectors.toMap(p -> p.mfaType().toUpperCase(java.util.Locale.ROOT), p -> p));
        this.clock       = clock;
    }

    public Set<String> supportedTypes() { return providers.keySet(); }

    public BackupCodes backupCodes() { return backupCodes; }

    // ── Reading ──────────────────────────────────────────────────────────────────

    /** All of the user's factors, pending and active. */
    public List<Factor> list(String userId) {
        migrateLegacyTotp(userId);
        return factors.findByUserId(userId);
    }

    /** Only the factors usable at login. */
    public List<Factor> activeFactors(String userId) {
        return list(userId).stream().filter(Factor::isActive).toList();
    }

    public Optional<Factor> find(String userId, String factorId) {
        return factors.findById(factorId).filter(f -> userId.equals(f.getUserId()));
    }

    /** The factor to challenge first at login: see {@link #PREFERENCE}. */
    public Optional<Factor> defaultFactor(List<Factor> active) {
        return active.stream().min(Comparator.comparingInt(f -> rank(f.getType())));
    }

    private static int rank(String type) {
        int i = PREFERENCE.indexOf(type == null ? "" : type.toUpperCase(java.util.Locale.ROOT));
        return i < 0 ? PREFERENCE.size() : i;
    }

    // ── Enrolment ────────────────────────────────────────────────────────────────

    /** Starts enrolling a factor of {@code type}; returns the pending factor and the one-time setup data. */
    public Started begin(String userId, String type, String label, Map<String, String> request) {
        MfaProvider provider = provider(type);
        BaseUser user = users.findById(userId)
                .orElseThrow(() -> new FactorException(Reason.NOT_FOUND, "Unknown user"));
        if (sendBlockedFor(provider, userId) != null) {
            throw new FactorException(Reason.TOO_MANY_REQUESTS, "Too many codes were requested. Try again later.");
        }

        // Restarting a setup replaces the half-finished one rather than piling up.
        for (Factor old : factors.findByUserId(userId)) {
            if (!old.isActive() && provider.mfaType().equalsIgnoreCase(old.getType())) factors.deleteById(old.getId());
        }

        Factor factor = new Factor();
        ids.assign(factor);
        factor.setUserId(userId);
        factor.setType(provider.mfaType());
        factor.setStatus(FactorStatus.PENDING);
        factor.setLabel(label != null && !label.isBlank() ? label.trim() : null);
        factor.setCreatedAt(Instant.now(clock));

        Map<String, Object> setup = provider.beginEnrollment(user, factor, request != null ? request : Map.of());
        factors.create(factor);
        return new Started(factor, setup != null ? setup : Map.of());
    }

    /** Proves possession of a pending factor and activates it. */
    public Confirmed confirm(String userId, String factorId, String proof) {
        Factor factor = find(userId, factorId)
                .orElseThrow(() -> new FactorException(Reason.NOT_FOUND, "Unknown factor"));
        if (factor.isActive()) {
            throw new FactorException(Reason.INVALID_STATE, "Factor is already active");
        }
        if (factor.getCreatedAt() != null && factor.getCreatedAt().plus(PENDING_TTL).isBefore(Instant.now(clock))) {
            factors.deleteById(factor.getId());
            throw new FactorException(Reason.EXPIRED, "Setup expired; start again");
        }
        BaseUser user = users.findById(userId)
                .orElseThrow(() -> new FactorException(Reason.NOT_FOUND, "Unknown user"));
        MfaProvider provider = provider(factor.getType());
        if (proof == null || proof.isBlank() || !provider.confirmEnrollment(user, factor, proof)) {
            throw new FactorException(Reason.INVALID_PROOF, "Invalid code");
        }

        factor.setStatus(FactorStatus.ACTIVE);
        factors.save(factor);

        // The first active factor brings the account's backup codes (one set for all factors).
        List<String> codes = backupCodes.exists(userId) ? null : backupCodes.generate(userId);
        syncUserFlags(userId);
        return new Confirmed(factor, codes);
    }

    /** Removes a factor; removing the last active one also drops the backup codes. */
    public void remove(String userId, String factorId) {
        Factor factor = find(userId, factorId)
                .orElseThrow(() -> new FactorException(Reason.NOT_FOUND, "Unknown factor"));
        factors.deleteById(factor.getId());
        syncUserFlags(userId);
        if (factors.findActiveByUserId(userId).isEmpty()) backupCodes.clear(userId);
    }

    // ── Login ────────────────────────────────────────────────────────────────────

    // Cap on messages (SMS, email) the server sends per user, whatever started them. Null limiter = no cap.
    private dev.tsk.auth.core.port.RateLimiter sendLimiter;
    private int maxSends;
    private java.time.Duration sendWindow = java.time.Duration.ofHours(1);

    public void setSendLimit(dev.tsk.auth.core.port.RateLimiter limiter, int maxSendsPerWindow, java.time.Duration window) {
        this.sendLimiter = maxSendsPerWindow > 0 ? limiter : null;
        this.maxSends = maxSendsPerWindow;
        if (window != null) this.sendWindow = window;
    }

    /** Counts one message for the user and returns how long to wait when the cap is used up, or null when it may go. */
    private java.time.Duration sendBlockedFor(MfaProvider provider, String userId) {
        if (sendLimiter == null || !provider.sendsMessages()) return null;
        dev.tsk.auth.core.port.RateLimiter.Decision d = sendLimiter.tryAcquire("mfa-send:" + userId, maxSends, sendWindow);
        return d.allowed() ? null : d.retryAfter();
    }

    /** Issues a login challenge for {@code factor}; returns the data the client needs to answer it. */
    public Map<String, Object> challenge(BaseUser user, Factor factor, String stateId) {
        MfaProvider provider = provider(factor.getType());
        java.time.Duration wait = sendBlockedFor(provider, user.getId());
        if (wait != null) {
            // Nothing is sent. The same shape the providers use for "not sent, try later".
            return Map.of("sent", false, "limited", true, "retryAfterSeconds", Math.max(1, wait.toSeconds()));
        }
        return provider.issueChallenge(user, factor, stateId);
    }

    /**
     * Checks {@code code} for the user: against the factor {@code factorId} if given, else every active
     * factor of {@code type} if given, else every active factor; then against the backup codes. True on
     * the first match.
     */
    public boolean verify(BaseUser user, String type, String factorId, String code, String stateId) {
        if (code == null || code.isBlank()) return false;
        for (Factor factor : activeFactors(user.getId())) {
            if (factorId != null && !factorId.equals(factor.getId())) continue;
            if (type != null && !type.equalsIgnoreCase(factor.getType())) continue;
            MfaProvider provider = providers.get(factor.getType().toUpperCase(java.util.Locale.ROOT));
            if (provider != null && provider.verify(user, factor, code, stateId)) return true;
        }
        return backupCodes.consume(user.getId(), code);
    }

    /** Step-up check for sensitive changes: any active factor, or a backup code. */
    public boolean verifyAny(BaseUser user, String code) {
        return verify(user, null, null, code, null);
    }

    // ── Internals ────────────────────────────────────────────────────────────────

    private MfaProvider provider(String type) {
        MfaProvider p = type == null ? null : providers.get(type.toUpperCase(java.util.Locale.ROOT));
        if (p == null) throw new FactorException(Reason.UNSUPPORTED_TYPE, "Unsupported factor type: " + type);
        return p;
    }

    /** Keeps {@code BaseUser.mfaEnabled}/{@code mfaType} equal to "has an active factor" / its default type. */
    private void syncUserFlags(String userId) {
        List<Factor> active = factors.findActiveByUserId(userId);
        String type = defaultFactor(active).map(Factor::getType).orElse(null);
        users.findById(userId).ifPresent(user -> {
            boolean enabled = !active.isEmpty();
            if (user.isMfaEnabled() != enabled || !java.util.Objects.equals(user.getMfaType(), type)) {
                user.setMfaEnabled(enabled);
                user.setMfaType(type);
                users.save(user);
            }
        });
    }

    /**
     * TOTP secrets stored before factors existed live on the user's credential record. The first time the
     * user is seen they become a proper ACTIVE TOTP factor (same encrypted secret, same replay step) and
     * the old fields are cleared, so there is exactly one place the secret lives.
     */
    private synchronized void migrateLegacyTotp(String userId) {
        UserCredential cred = credentials.findByUserId(userId).orElse(null);
        if (cred == null || !cred.hasTotp()) return;

        boolean alreadyHasTotp = factors.findByUserId(userId).stream()
                .anyMatch(f -> "TOTP".equalsIgnoreCase(f.getType()));
        if (!alreadyHasTotp) {
            Factor factor = new Factor();
            ids.assign(factor);
            factor.setUserId(userId);
            factor.setType("TOTP");
            factor.setStatus(FactorStatus.ACTIVE);
            factor.setLabel("Authenticator app");
            factor.setCreatedAt(Instant.now(clock));
            Map<String, String> data = new HashMap<>();
            data.put("secret", cred.getTotpSecret());
            factor.setData(data);
            factor.setCounter(cred.getLastUsedTotpStep());
            factors.create(factor);
        }
        cred.setTotpSecret(null);
        cred.setLastUsedTotpStep(null);
        credentials.save(cred);
        syncUserFlags(userId);
    }

    /** Test/diagnostic helper: the factors as plain maps safe to show to the owner (no secrets). */
    public static List<Map<String, Object>> describe(List<Factor> list) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Factor f : list) {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("id", f.getId());
            m.put("type", f.getType());
            m.put("status", f.getStatus().name());
            if (f.getLabel() != null) m.put("label", f.getLabel());
            m.put("createdAt", f.getCreatedAt());
            if (f.getLastUsedAt() != null) m.put("lastUsedAt", f.getLastUsedAt());
            out.add(m);
        }
        return out;
    }
}
