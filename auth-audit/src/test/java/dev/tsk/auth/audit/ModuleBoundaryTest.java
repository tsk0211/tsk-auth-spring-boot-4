package dev.tsk.auth.audit;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The audit module is optional and usable on its own (behind a gateway, in a service that never loads the starter), so it may
 * depend on the core and on auth-spring and on nothing else of this library. Without this check one import is enough to tie it
 * to the rest, and nobody would notice until a service tried to leave the starter out.
 */
class ModuleBoundaryTest {

    private static final List<String> FORBIDDEN = List.of("dev.tsk.auth.autoconfigure", "dev.tsk.auth.provider",
            "dev.tsk.auth.adapter", "dev.tsk.auth.mailer", "dev.tsk.auth.notifications", "dev.tsk.auth.cache",
            "dev.tsk.auth.kafka", "dev.tsk.auth.gateway", "dev.tsk.auth.token");

    @Test
    void theModuleOnlyUsesTheCoreAndAuthSpring() throws Exception {
        Path moduleRoot = Paths.get("").toAbsolutePath();
        List<String> offenders = new ArrayList<>();
        try (Stream<Path> files = Files.walk(moduleRoot.resolve("src/main/java"))) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                for (String line : Files.readAllLines(file)) {
                    String l = line.trim();
                    if (l.startsWith("*") || l.startsWith("//") || l.startsWith("/*") || l.startsWith("\"")) continue;   // comments, and string names (afterName ordering hints)
                    for (String forbidden : FORBIDDEN) {
                        if (l.contains(forbidden)) offenders.add(moduleRoot.relativize(file) + ": " + l);
                    }
                }
            }
        }
        assertThat(offenders).as("auth-audit may use auth-core and auth-spring only").isEmpty();
    }
}
