package dev.tsk.sample;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * The auth service of the sample.
 *
 * <p>Nothing special is needed to make the library find {@code SampleUser}: the JPA adapter scans the application's own
 * packages as well as its own. (Older versions replaced Spring Boot's default scan and needed an explicit
 * {@code @EntityScan} listing both.)
 */
@SpringBootApplication
public class SampleApplication {
    public static void main(String[] args) {
        SpringApplication.run(SampleApplication.class, args);
    }
}
