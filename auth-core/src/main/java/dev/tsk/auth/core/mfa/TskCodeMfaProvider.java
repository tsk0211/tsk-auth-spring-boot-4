package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.provider.MfaProvider;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalLong;

/**
 * The shared flow of a second factor that sends a one-time code to a destination (a phone number, an email
 * address) and has it typed back. Storing, binding, expiring and checking the code is {@link CodeChallenges};
 * a subclass decides the destination, how it is masked and how the code is delivered.
 *
 * <p>Enrollment binds the code to {@code enroll}; a sign-in binds it to its auth state, and a step-up with no
 * state to {@code stepup}, so a code issued for one can't be used for another.
 */
public abstract class TskCodeMfaProvider implements MfaProvider {

    protected static final String ENROLL = "enroll";
    protected static final String STEP_UP = "stepup";

    /** The code store; subclasses issue codes through it in {@link #deliver}. */
    protected final CodeChallenges codes;

    private final String field;

    /**
     * @param field the key the destination uses in the request, the factor data and the response
     *              (for example {@code phone} or {@code address})
     */
    protected TskCodeMfaProvider(FactorStore factors, byte[] key, String channel, String field,
                                 long expiryMinutes, int maxAttempts, long resendCooldownSeconds, Clock clock) {
        this.field = field;
        this.codes = new CodeChallenges(factors, key, channel, new CodeChallenges.Settings(
                Duration.ofMinutes(expiryMinutes), maxAttempts, Duration.ofSeconds(resendCooldownSeconds)), clock);
    }

    /** The normalized destination from the request value (or the user's own one), or a FactorException. */
    protected abstract String destination(BaseUser user, String requested);

    /** The destination as it may be shown back to the user. */
    protected abstract String masked(String destination);

    /** The label prefix for a new factor, for example {@code "Phone "}. */
    protected abstract String labelPrefix();

    /** Issues a code bound to {@code binding} and delivers it; false when it could not be sent. */
    protected abstract boolean deliver(Factor factor, String destination, String binding, boolean persist);

    @Override
    public boolean sendsMessages() { return true; }

    @Override
    public Map<String, Object> beginEnrollment(BaseUser user, Factor factor, Map<String, String> request) {
        String destination = destination(user, request.get(field));
        factor.data(field, destination);
        if (factor.getLabel() == null) factor.setLabel(labelPrefix() + masked(destination));

        // Not persisted here: the factor service stores it right after this returns.
        if (!deliver(factor, destination, ENROLL, false)) {
            throw new FactorException(Reason.INVALID_STATE, "The code could not be sent");
        }
        return Map.of(field, masked(destination), "expiresInSeconds", codes.expiry().toSeconds());
    }

    @Override
    public boolean confirmEnrollment(BaseUser user, Factor factor, String proof) {
        return codes.check(factor, proof, ENROLL);
    }

    @Override
    public Map<String, Object> issueChallenge(BaseUser user, Factor factor, String stateId) {
        String binding = binding(stateId);
        String destination = factor.data(field);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(field, destination != null ? masked(destination) : "");

        OptionalLong wait = codes.cooldownRemainingSeconds(factor, binding);
        if (wait.isPresent()) {
            out.put("sent", false);
            out.put("retryAfterSeconds", wait.getAsLong());
            return out;
        }
        boolean sent = destination != null && deliver(factor, destination, binding, true);
        out.put("sent", sent);
        if (sent) out.put("expiresInSeconds", codes.expiry().toSeconds());
        return out;
    }

    @Override
    public boolean verify(BaseUser user, Factor factor, String code, String stateId) {
        return codes.check(factor, code, binding(stateId));
    }

    private static String binding(String stateId) {
        return stateId == null ? STEP_UP : "login:" + stateId;
    }
}
