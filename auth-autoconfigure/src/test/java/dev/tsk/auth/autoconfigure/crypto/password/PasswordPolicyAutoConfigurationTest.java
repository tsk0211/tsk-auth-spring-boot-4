package dev.tsk.auth.autoconfigure.crypto.password;

import dev.tsk.auth.core.password.PasswordPolicy;
import dev.tsk.auth.core.password.PasswordViolation;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordPolicyAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(PasswordPolicyAutoConfiguration.class));

    private static List<String> codes(PasswordPolicy p, String password) {
        return p.check(password).stream().map(PasswordViolation::code).toList();
    }

    @Test
    void defaultPolicyIsTheTskOne() {
        runner.run(ctx -> {
            PasswordPolicy p = ctx.getBean(PasswordPolicy.class);
            assertInstanceOf(TskPasswordPolicy.class, p);
            assertEquals(List.of(PasswordViolation.TOO_COMMON), codes(p, "password123"));
        });
    }

    @Test
    void propertiesChangeTheRules() {
        runner.withPropertyValues("tsk.auth.password-policy.min-length=12",
                        "tsk.auth.password-policy.min-character-classes=3",
                        "tsk.auth.password-policy.reject-common=false")
                .run(ctx -> {
                    PasswordPolicy p = ctx.getBean(PasswordPolicy.class);
                    assertEquals(List.of(PasswordViolation.TOO_SHORT), codes(p, "Kettle-42"));
                    assertEquals(List.of(PasswordViolation.TOO_SIMPLE), codes(p, "kettlebluesky42"));
                    assertTrue(codes(p, "Password1234").isEmpty());
                });
    }

    @Test
    void extraListIsAddedToTheBundledOne() {
        runner.withPropertyValues("tsk.auth.password-policy.common-passwords-location=classpath:tsk-extra-passwords.txt")
                .run(ctx -> {
                    PasswordPolicy p = ctx.getBean(PasswordPolicy.class);
                    assertEquals(List.of(PasswordViolation.TOO_COMMON), codes(p, "Company2026"));
                    assertEquals(List.of(PasswordViolation.TOO_COMMON), codes(p, "password123"));
                });
    }

    @Test
    void missingExtraListFailsStartup() {
        runner.withPropertyValues("tsk.auth.password-policy.common-passwords-location=classpath:nope.txt")
                .run(ctx -> assertTrue(ctx.getStartupFailure() != null));
    }

    @Test
    void anApplicationBeanReplacesIt() {
        PasswordPolicy own = (password, identity) -> List.of();
        runner.withBean(PasswordPolicy.class, () -> own)
                .run(ctx -> assertSame(own, ctx.getBean(PasswordPolicy.class)));
    }
}
