package dev.tsk.auth.autoconfigure.crypto.password;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.util.ClassUtils;

import java.util.Objects;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Writes new hashes with one configured algorithm, and verifies any hash it recognises by its own format.
 *
 * <p>Stored hashes carry their algorithm and cost, so changing the settings never locks anyone out:
 * <ul>
 *   <li>{@code $2a$ / $2b$ / $2y$}: BCrypt, at whatever cost the hash was made with;</li>
 *   <li>{@code $argon2...}: Argon2, with the parameters inside the hash (needs BouncyCastle);</li>
 *   <li>{@code {id}...}: Spring Security's prefixed format, so hashes written by a
 *       {@code DelegatingPasswordEncoder} also verify.</li>
 * </ul>
 * New hashes are written without a prefix, the same format tsk-auth has always stored.
 * {@link #upgradeEncoding(String)} reports hashes that were not made with the current settings.
 */
public final class FormatAwarePasswordEncoder implements PasswordEncoder {

    /** BCrypt's modular-crypt form: version, two-digit cost, then 53 characters of salt and hash. */
    private static final Pattern BCRYPT = Pattern.compile("^\\$2[aby]?\\$(\\d\\d)\\$[./A-Za-z0-9]{53}$");
    private static final String ARGON2 = "$argon2";
    private static final String ARGON2ID = "$argon2id$";
    private static final String BOUNCY_CASTLE = "org.bouncycastle.crypto.params.Argon2Parameters";

    private final PasswordEncoder target;
    private final Predicate<String> isCurrent;
    private final PasswordEncoder bcryptVerifier = new BCryptPasswordEncoder();
    private volatile PasswordEncoder argon2Verifier;
    private volatile PasswordEncoder prefixedVerifier;

    private FormatAwarePasswordEncoder(PasswordEncoder target, Predicate<String> isCurrent) {
        this.target = target;
        this.isCurrent = isCurrent;
    }

    /** New hashes use BCrypt at {@code strength} (4 to 31; tsk-auth's default is 12). */
    public static FormatAwarePasswordEncoder bcrypt(int strength) {
        if (strength < 4 || strength > 31) {
            throw new IllegalArgumentException("BCrypt strength must be between 4 and 31, got " + strength);
        }
        return new FormatAwarePasswordEncoder(new BCryptPasswordEncoder(strength), hash -> {
            Matcher m = BCRYPT.matcher(hash);
            return m.matches() && Integer.parseInt(m.group(1)) == strength;
        });
    }

    /** New hashes use Argon2id with these parameters. Fails at once when BouncyCastle is missing. */
    public static FormatAwarePasswordEncoder argon2(int saltLength, int hashLength, int parallelism,
                                                    int memoryKib, int iterations) {
        requireBouncyCastle();
        Argon2PasswordEncoder argon2 = new Argon2PasswordEncoder(saltLength, hashLength, parallelism, memoryKib, iterations);
        return new FormatAwarePasswordEncoder(argon2,
                hash -> hash.startsWith(ARGON2ID) && !argon2.upgradeEncoding(hash));
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return target.encode(Objects.requireNonNull(rawPassword, "rawPassword"));
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        if (rawPassword == null || encodedPassword == null || encodedPassword.isEmpty()) return false;
        if (encodedPassword.startsWith("{")) return prefixed().matches(rawPassword, encodedPassword);
        if (BCRYPT.matcher(encodedPassword).matches()) return bcryptVerifier.matches(rawPassword, encodedPassword);
        if (encodedPassword.startsWith(ARGON2)) return argon2().matches(rawPassword, encodedPassword);
        return false;
    }

    @Override
    public boolean upgradeEncoding(String encodedPassword) {
        if (encodedPassword == null || encodedPassword.isEmpty()) return false;
        return !isCurrent.test(encodedPassword);
    }

    private PasswordEncoder argon2() {
        PasswordEncoder v = argon2Verifier;
        if (v == null) {
            requireBouncyCastle();
            v = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
            argon2Verifier = v;
        }
        return v;
    }

    private PasswordEncoder prefixed() {
        PasswordEncoder v = prefixedVerifier;
        if (v == null) {
            v = PasswordEncoderFactories.createDelegatingPasswordEncoder();
            prefixedVerifier = v;
        }
        return v;
    }

    static boolean bouncyCastlePresent() {
        return ClassUtils.isPresent(BOUNCY_CASTLE, FormatAwarePasswordEncoder.class.getClassLoader());
    }

    private static void requireBouncyCastle() {
        if (!bouncyCastlePresent()) {
            throw new IllegalStateException(
                    "Argon2 needs BouncyCastle: add org.bouncycastle:bcprov-jdk18on to the application");
        }
    }
}
