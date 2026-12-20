package com.example.app;

import org.springframework.data.mongodb.repository.MongoRepository;

/**
 * Stands in for a consuming application's own Mongo repository. It is deliberately a top-level interface:
 * Spring Data ignores NESTED repository interfaces by default, which would make the regression test below
 * pass or fail for the wrong reason.
 */
public interface AppThingRepository extends MongoRepository<AppThing, String> {
}
