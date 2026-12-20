package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoTokenCutoff;
import dev.tsk.auth.core.port.TokenCutoffStore;
import org.springframework.data.mongodb.core.MongoTemplate;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

public class MongoTokenCutoffStore implements TokenCutoffStore {

    private final MongoTemplate mongo;

    public MongoTokenCutoffStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Optional<Instant> findCutoff(String userId) {
        return Optional.ofNullable(mongo.findById(userId, MongoTokenCutoff.class)).map(MongoTokenCutoff::validAfter);
    }

    @Override
    public void setCutoff(String userId, Instant cutoff) {
        // save() is replace-by-_id: the user's one document is created or overwritten atomically.
        mongo.save(new MongoTokenCutoff(userId, cutoff.truncatedTo(ChronoUnit.MILLIS)));
    }
}
