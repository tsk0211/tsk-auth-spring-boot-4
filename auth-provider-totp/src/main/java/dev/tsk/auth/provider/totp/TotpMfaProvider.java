package dev.tsk.auth.provider.totp;

import dev.samstevens.totp.code.CodeGenerator;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.HashingAlgorithm;
import dev.samstevens.totp.exceptions.CodeGenerationException;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import dev.tsk.auth.core.provider.MfaProvider;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalLong;

/**
 * TOTP (Google Authenticator, Authy, 1Password, ...) as a second factor. The base32 secret lives in the
 * factor's {@code data.secret}, AES-256-GCM encrypted via {@link TotpSecretEncryptor}; it is decrypted in
 * memory just before a check and never logged. The window allows ±1 period (90 seconds) for clock drift.
 *
 * <b>Replay protection.</b> A TOTP code stays mathematically valid for the whole ±1 window, so a code
 * an attacker has seen (shoulder-surfing, a phishing page relaying it, a log) could otherwise be used
 * again for up to 90 seconds. The provider works out which 30-second step the code actually belongs to
 * and accepts it only if that step is strictly newer than the factor's {@code counter}, raised atomically
 * through {@link FactorStore#advanceCounter}. (Remembering the <i>current clock</i> step instead is not
 * enough: it would let a code from the previous step be replayed as soon as the clock ticks over.)
 * Confirming the enrolment records the step of the confirming code, so that code cannot be replayed at
 * the next login either.
 */
public class TotpMfaProvider implements MfaProvider {

    public static final String TYPE = "TOTP";
    static final String SECRET = "secret";

    /** RFC 6238 default period. Must match the period the authenticator app was enrolled with. */
    static final long TIME_STEP_SECONDS = 30;
    /** Accepted drift: this many steps before and after the current one. */
    static final int ALLOWED_DISCREPANCY = 1;

    private final FactorStore factorStore;
    private final TotpSecretEncryptor secretEncryptor;
    private final String issuer;
    private final CodeGenerator codeGenerator = new DefaultCodeGenerator();
    private final SecretGenerator secretGenerator = new DefaultSecretGenerator(32);
    private final Clock clock;

    public TotpMfaProvider(FactorStore factorStore, TotpSecretEncryptor secretEncryptor, String issuer) {
        this(factorStore, secretEncryptor, issuer, Clock.systemUTC());
    }

    /** Visible for tests: lets them move time across step boundaries. */
    TotpMfaProvider(FactorStore factorStore, TotpSecretEncryptor secretEncryptor, String issuer, Clock clock) {
        this.factorStore     = factorStore;
        this.secretEncryptor = secretEncryptor;
        this.issuer          = issuer;
        this.clock           = clock;
    }

    @Override
    public String mfaType() { return TYPE; }

    /** Generates the secret and the otpauth:// URI the client renders as a QR code. Shown once. */
    @Override
    public Map<String, Object> beginEnrollment(BaseUser user, Factor factor, Map<String, String> request) {
        String secret = secretGenerator.generate();
        factor.data(SECRET, secretEncryptor.encrypt(secret));
        if (factor.getLabel() == null) factor.setLabel("Authenticator app");

        String account = user.getEmail() != null ? user.getEmail() : user.getId();
        String qrUri = new QrData.Builder()
                .label(account)
                .secret(secret)
                .issuer(issuer)
                .algorithm(HashingAlgorithm.SHA1)
                .digits(6)
                .period((int) TIME_STEP_SECONDS)
                .build()
                .getUri();

        Map<String, Object> setup = new LinkedHashMap<>();
        setup.put("secret", secret);
        setup.put("qrUri", qrUri);
        return setup;
    }

    @Override
    public boolean confirmEnrollment(BaseUser user, Factor factor, String proof) {
        String stored = factor.data(SECRET);
        if (stored == null || proof == null) return false;
        OptionalLong step = matchStep(secretEncryptor.decrypt(stored), proof.trim());
        if (step.isEmpty()) return false;
        factor.setCounter(step.getAsLong());
        return true;
    }

    // TOTP is app-generated: no server-side challenge. The client just prompts "Enter the code from your app."

    @Override
    public boolean verify(BaseUser user, Factor factor, String code, String stateId) {
        if (code == null || code.isBlank() || factor == null) return false;
        String stored = factor.data(SECRET);
        if (stored == null || stored.isBlank()) return false;

        // Decrypt the stored secret before verification, never pass the ciphertext to the verifier.
        OptionalLong matchedStep = matchStep(secretEncryptor.decrypt(stored), code.trim());
        if (matchedStep.isEmpty()) return false;

        long step = matchedStep.getAsLong();
        // The code is a genuine TOTP code, but it is only usable if it is newer than the last one
        // accepted. A stale step is a replay.
        if (factor.getCounter() != null && step <= factor.getCounter()) return false;
        // Atomic compare-and-set: of two parallel requests with the same code only one advances.
        return factorStore.advanceCounter(factor.getId(), step, clock.instant());
    }

    /**
     * Returns the 30-second step the code belongs to, if it matches any step within the allowed drift
     * of the current one. All candidate steps are always evaluated and compared in constant time, so
     * the outcome does not leak through timing. If (with probability ~1e-6) a code matches two steps,
     * the newest wins.
     */
    private OptionalLong matchStep(String secret, String code) {
        long currentStep = clock.instant().getEpochSecond() / TIME_STEP_SECONDS;
        byte[] submitted = code.getBytes(StandardCharsets.UTF_8);
        long best = Long.MIN_VALUE;
        boolean found = false;
        for (long step = currentStep - ALLOWED_DISCREPANCY; step <= currentStep + ALLOWED_DISCREPANCY; step++) {
            String expected;
            try {
                expected = codeGenerator.generate(secret, step);
            } catch (CodeGenerationException e) {
                return OptionalLong.empty();   // unusable secret: fail closed
            }
            if (MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), submitted) && (!found || step > best)) {
                best = step;
                found = true;
            }
        }
        return found ? OptionalLong.of(best) : OptionalLong.empty();
    }
}
