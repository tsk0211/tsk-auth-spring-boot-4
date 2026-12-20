package dev.tsk.auth.autoconfigure.crypto.password;

import dev.tsk.auth.core.password.PasswordPolicy;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.HashSet;
import java.util.Set;

/**
 * The {@link PasswordPolicy} applied on sign-up, password change and reset. An application that defines its own
 * {@code PasswordPolicy} bean replaces it.
 */
@AutoConfiguration
@EnableConfigurationProperties(PasswordPolicyProperties.class)
public class PasswordPolicyAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(PasswordPolicy.class)
    public PasswordPolicy tskPasswordPolicy(PasswordPolicyProperties props, ResourceLoader resources) {
        Set<String> common = new HashSet<>();
        if (props.isRejectCommon()) {
            common.addAll(CommonPasswordList.bundled());
            String extra = props.getCommonPasswordsLocation();
            if (extra != null && !extra.isBlank()) common.addAll(load(resources.getResource(extra.trim()), extra));
        }
        return new TskPasswordPolicy(props.toRules(), common);
    }

    private static Set<String> load(Resource resource, String location) {
        if (!resource.exists()) {
            throw new IllegalStateException("tsk.auth.password-policy.common-passwords-location not found: " + location);
        }
        try (InputStream in = resource.getInputStream()) {
            return CommonPasswordList.read(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
