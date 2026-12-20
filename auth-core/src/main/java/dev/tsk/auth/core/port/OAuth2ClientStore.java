package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.OAuth2Client;

import java.util.Optional;

public interface OAuth2ClientStore {

    OAuth2Client save(OAuth2Client client);

    /**
     * Inserts a brand-new record whose id was just generated. Unlike {@link #save}, which updates when
     * the id exists, this must fail rather than overwrite an existing record. The default falls back
     * to {@code save} so custom stores keep working; the JPA and Mongo adapters override it.
     */
    default OAuth2Client create(OAuth2Client client) {
        return save(client);
    }


    Optional<OAuth2Client> findByClientId(String clientId);

    void deactivate(String clientId);
}
