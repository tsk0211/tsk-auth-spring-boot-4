package dev.tsk.auth.autoconfigure.crypto.password;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordEncoderAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(PasswordEncoderAutoConfiguration.class));

    @Test
    void defaultIsBcrypt12() {
        runner.run(ctx -> assertThat(ctx.getBean(PasswordEncoder.class).encode("pw-123456")).startsWith("$2a$12$"));
    }

    @Test
    void strengthIsConfigurable() {
        runner.withPropertyValues("tsk.auth.password.bcrypt-strength=10")
                .run(ctx -> assertThat(ctx.getBean(PasswordEncoder.class).encode("pw-123456")).startsWith("$2a$10$"));
    }

    @Test
    void argon2IsSelectable() {
        runner.withPropertyValues("tsk.auth.password.algorithm=argon2", "tsk.auth.password.argon2.memory-kib=1024")
                .run(ctx -> assertThat(ctx.getBean(PasswordEncoder.class).encode("pw-123456")).startsWith("$argon2id$"));
    }

    @Test
    void badStrengthFailsStartup() {
        runner.withPropertyValues("tsk.auth.password.bcrypt-strength=2")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    @SuppressWarnings("deprecation")
    void applicationEncoderWins() {
        runner.withBean(PasswordEncoder.class, NoOpPasswordEncoder::getInstance)
                .run(ctx -> assertThat(ctx.getBean(PasswordEncoder.class)).isSameAs(NoOpPasswordEncoder.getInstance()));
    }
}
