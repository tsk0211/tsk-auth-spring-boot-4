package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaOAuth2Client;
import dev.tsk.auth.adapter.jpa.repository.JpaOAuth2ClientRepository;
import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

public class JpaOAuth2ClientStore implements OAuth2ClientStore {

    private final JpaOAuth2ClientRepository repo;

    public JpaOAuth2ClientStore(JpaOAuth2ClientRepository repo) {
        this.repo = repo;
    }

    @Override
    public OAuth2Client save(OAuth2Client client) {
        return toDomain(repo.save(toEntity(client)));
    }

    @Override
    @Transactional
    public OAuth2Client create(OAuth2Client client) {
        JpaOAuth2Client entity = toEntity(client);
        if (entity.getId() != null && repo.existsById(entity.getId())) {
            throw new IllegalStateException("A OAuth client with id " + entity.getId() + " already exists");
        }
        return toDomain(repo.save(entity));
    }

    @Override
    public Optional<OAuth2Client> findByClientId(String clientId) {
        return repo.findByClientId(clientId).map(this::toDomain);
    }

    @Override
    @Transactional
    public void deactivate(String clientId) {
        repo.deactivateByClientId(clientId);
    }

    private OAuth2Client toDomain(JpaOAuth2Client e) {
        OAuth2Client c = new OAuth2Client();
        c.setId(e.getId());
        c.setClientId(e.getClientId());
        c.setHashedSecret(e.getHashedSecret());
        c.setName(e.getName());
        c.setScopes(e.getScopes());
        c.setActive(e.isActive());
        c.setCreatedAt(e.getCreatedAt());
        return c;
    }

    private JpaOAuth2Client toEntity(OAuth2Client c) {
        JpaOAuth2Client e = new JpaOAuth2Client();
        if (c.getId() != null) e.setId(c.getId());
        e.setClientId(c.getClientId());
        e.setHashedSecret(c.getHashedSecret());
        e.setName(c.getName());
        e.setScopes(c.getScopes());
        e.setActive(c.isActive());
        return e;
    }
}
