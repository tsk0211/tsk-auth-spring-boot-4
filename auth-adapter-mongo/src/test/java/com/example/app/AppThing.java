package com.example.app;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/** Stands in for a consuming application's own document. */
@Document("app_things")
public class AppThing {
    @Id
    public String id;
    public String name;
}
