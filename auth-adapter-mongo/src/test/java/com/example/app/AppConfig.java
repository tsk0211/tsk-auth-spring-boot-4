package com.example.app;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.id.IdAssigner;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;

/**
 * A stand-in "consuming application": its own package (NOT under dev.tsk.auth.adapter.mongo — a real app
 * never is, and an overlapping package would make Spring scan the same repository twice), its own
 * repository, and the two beans auth-autoconfigure normally supplies to the Mongo adapter.
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class AppConfig {
    @Bean IdAssigner ids() { return new IdAssigner(spec -> "U-1"); }
    @Bean ObjectMapper objectMapper() { return new ObjectMapper(); }
}
