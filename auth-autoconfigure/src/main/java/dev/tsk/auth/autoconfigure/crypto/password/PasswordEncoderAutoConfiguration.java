package dev.tsk.auth.autoconfigure.crypto.password;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * The one {@link PasswordEncoder} every tsk-auth component hashes and checks passwords and PINs with.
 * An application that defines its own {@code PasswordEncoder} bean replaces it; that encoder then has to
 * verify the unprefixed BCrypt hashes already stored (a plain {@code DelegatingPasswordEncoder} does not,
 * unless its default-for-matches is set to BCrypt).
 */
@AutoConfiguration
@EnableConfigurationProperties(PasswordEncoderProperties.class)
public class PasswordEncoderAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(PasswordEncoder.class)
    public PasswordEncoder tskPasswordEncoder(PasswordEncoderProperties props) {
        return switch (props.getAlgorithm()) {
            case BCRYPT -> FormatAwarePasswordEncoder.bcrypt(props.getBcryptStrength());
            case ARGON2 -> {
                PasswordEncoderProperties.Argon2 a = props.getArgon2();
                yield FormatAwarePasswordEncoder.argon2(a.getSaltLength(), a.getHashLength(),
                        a.getParallelism(), a.getMemoryKib(), a.getIterations());
            }
        };
    }
}
