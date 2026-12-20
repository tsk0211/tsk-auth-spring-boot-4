package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.model.ExternalProvider;
import dev.tsk.auth.core.port.ProviderCatalog;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * The live providers are the ones with a client registration, minus any switched off with {@code idp.<id>.enabled=false}.
 *
 * Registrations come from {@code idp.<id>.*} (auth-provider-oidc: client id, client secret and, for providers that are
 * not built in, the OpenID configuration URL, all from environment variables) and from Spring's own
 * {@code spring.security.oauth2.client.registration.*}. An {@code idp} provider that is switched off is never registered;
 * the explicit {@code false} is also honoured here so it can hide a statically registered one too. Read at startup: a
 * change needs a restart.
 */
public class RegistrationProviderCatalog implements ProviderCatalog {

    private final ObjectProvider<ClientRegistrationRepository> registrations;
    private final Environment env;

    public RegistrationProviderCatalog(ObjectProvider<ClientRegistrationRepository> registrations, Environment env) {
        this.registrations = registrations;
        this.env = env;
    }

    @Override
    public List<ExternalProvider> live() {
        ClientRegistrationRepository repository = registrations.getIfAvailable();
        if (!(repository instanceof Iterable<?> all)) return List.of();
        List<ExternalProvider> live = new ArrayList<>();
        for (Object o : all) {
            ClientRegistration registration = (ClientRegistration) o;
            if (switchedOn(registration.getRegistrationId())) live.add(describe(registration));
        }
        // Spring's registration store keeps no order, so give the frontend a stable one: alphabetical by display name.
        live.sort(Comparator.comparing((ExternalProvider p) -> p.name().toLowerCase(Locale.ROOT)).thenComparing(ExternalProvider::id));
        return live;
    }

    @Override
    public boolean isLive(String id) {
        if (id == null || id.isBlank()) return false;
        ClientRegistrationRepository repository = registrations.getIfAvailable();
        return repository != null && repository.findByRegistrationId(id) != null && switchedOn(id);
    }

    /** Unset means on: being registered is what makes a provider available. Only an explicit false turns it off. */
    private boolean switchedOn(String id) {
        return env.getProperty("idp." + id + ".enabled", Boolean.class, true);
    }

    private static ExternalProvider describe(ClientRegistration r) {
        String id = r.getRegistrationId();
        String name = r.getClientName();
        if (name == null || name.isBlank() || name.equals(id)) {
            name = id.substring(0, 1).toUpperCase(Locale.ROOT) + id.substring(1);
        }
        String type = r.getScopes() != null && r.getScopes().contains("openid") ? "oidc" : "oauth2";
        return new ExternalProvider(id, name, type);
    }
}
