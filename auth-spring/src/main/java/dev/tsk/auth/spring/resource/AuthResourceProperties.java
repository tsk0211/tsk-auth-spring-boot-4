package dev.tsk.auth.spring.resource;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/** {@code tsk.auth.resource.*} — where to scan for {@code @AuthResource}-annotated types. */
@ConfigurationProperties(prefix = "tsk.auth.resource")
public class AuthResourceProperties {

    /**
     * Packages to scan for {@code @AuthResource}. Empty (the default) auto-detects the
     * {@code @SpringBootApplication} package, same convention Spring Boot's own entity scanning
     * uses.
     */
    private List<String> basePackages = List.of();

    public List<String> getBasePackages() { return basePackages; }
    public void setBasePackages(List<String> basePackages) { this.basePackages = basePackages; }
}
