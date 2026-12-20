package dev.tsk.sample.agent;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * The business service of the sample.
 *
 * <p>The JPA adapter registers its own entity and repository packages <i>in addition to</i> the application's, so this
 * class needs no {@code @EntityScan} or {@code @EnableJpaRepositories}. (Older versions replaced Spring Boot's default
 * scan and needed both, listing the adapter's packages and your own.)
 */
@SpringBootApplication
public class AgentApplication {
    public static void main(String[] args) {
        SpringApplication.run(AgentApplication.class, args);
    }
}
