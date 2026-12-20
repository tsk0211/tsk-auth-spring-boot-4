package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.ExternalProvider;

import java.util.List;

/**
 * Port for asking which external sign-in providers can be used right now. A provider is live when it is set up
 * (its client id and secret are configured) and has not been switched off. This is decided at startup from the
 * environment: changing it is a configuration change and a restart, not a runtime switch.
 *
 * The default implementation (auth-provider-oauth2) reads Spring's client registrations; with no OAuth2 module on
 * the classpath there is no catalog and no provider is offered.
 */
public interface ProviderCatalog {

    /** Every live provider, in a stable order (alphabetical by display name). */
    List<ExternalProvider> live();

    /** Whether {@code id} is a live provider. Unknown ids are not live. */
    default boolean isLive(String id) {
        return live().stream().anyMatch(p -> p.id().equals(id));
    }
}
