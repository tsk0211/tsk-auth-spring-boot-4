package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoOAuth2Client;
import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoOAuth2ClientStore implements OAuth2ClientStore {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private final MongoTemplate mongo;

    public MongoOAuth2ClientStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public OAuth2Client save(OAuth2Client client) {
        MongoOAuth2Client doc = toDocument(client);
        if (doc.getId() == null) doc.setId(ids.generate(dev.tsk.auth.core.model.OAuth2Client.class));
        MongoOAuth2Client existing = mongo.findById(doc.getId(), MongoOAuth2Client.class);
        doc.setCreatedAt(existing != null && existing.getCreatedAt() != null ? existing.getCreatedAt()
                : client.getCreatedAt() != null ? client.getCreatedAt().truncatedTo(ChronoUnit.MILLIS) : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        return toDomain(mongo.save(doc));
    }

    @Override
    public OAuth2Client create(OAuth2Client client) {
        MongoOAuth2Client doc = toDocument(client);
        if (doc.getId() == null) doc.setId(ids.generate(dev.tsk.auth.core.model.OAuth2Client.class));
        doc.setCreatedAt(client.getCreatedAt() != null ? client.getCreatedAt().truncatedTo(ChronoUnit.MILLIS)
                : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        return toDomain(mongo.insert(doc));
    }

    @Override
    public Optional<OAuth2Client> findByClientId(String clientId) {
        if (clientId == null) return Optional.empty();
        return Optional.ofNullable(mongo.findOne(Query.query(where("clientId").is(clientId)), MongoOAuth2Client.class))
                .map(this::toDomain);
    }

    @Override
    public void deactivate(String clientId) {
        mongo.updateFirst(Query.query(where("clientId").is(clientId)),
                Update.update("active", false), MongoOAuth2Client.class);
    }

    private OAuth2Client toDomain(MongoOAuth2Client d) {
        OAuth2Client c = new OAuth2Client();
        c.setId(d.getId());
        c.setClientId(d.getClientId());
        c.setHashedSecret(d.getHashedSecret());
        c.setName(d.getName());
        c.setScopes(d.getScopes());
        c.setActive(d.isActive());
        c.setCreatedAt(d.getCreatedAt());
        return c;
    }

    private MongoOAuth2Client toDocument(OAuth2Client c) {
        MongoOAuth2Client d = new MongoOAuth2Client();
        d.setId(c.getId());
        d.setClientId(c.getClientId());
        d.setHashedSecret(c.getHashedSecret());
        d.setName(c.getName());
        d.setScopes(c.getScopes());
        d.setActive(c.isActive());
        return d;
    }
}
