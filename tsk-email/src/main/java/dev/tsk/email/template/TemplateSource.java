package dev.tsk.email.template;

import java.util.Optional;

/**
 * Where templates come from. Implement this to serve templates from a database, a config server and so
 * on. The library ships a classpath source and an external-folder source; sources are consulted in
 * Spring {@code @Order} (lowest number first) and the first one that has the key wins.
 */
public interface TemplateSource {

    Optional<EmailTemplate> find(String key);
}
