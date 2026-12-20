package dev.tsk.auth.adapter.jpa;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards the migration folder: a version number used twice makes Flyway refuse to start, and the case-insensitive unique
 * indexes are what the lookups' LOWER(...) comparisons rely on. (The migrations themselves run for real in the sample suite.)
 */
class MigrationFilesTest {

    private static Resource[] migrations() throws Exception {
        return new PathMatchingResourcePatternResolver().getResources("classpath*:db/tsk-auth/migration/V*.sql");
    }

    @Test
    void everyVersionIsUsedOnce() throws Exception {
        Pattern version = Pattern.compile("V(\\d+)__.*\\.sql");
        Set<Integer> seen = new HashSet<>();
        for (Resource r : migrations()) {
            Matcher m = version.matcher(r.getFilename());
            assertThat(m.matches()).as(r.getFilename()).isTrue();
            assertThat(seen.add(Integer.parseInt(m.group(1)))).as("duplicate version in " + r.getFilename()).isTrue();
        }
        assertThat(seen).contains(1, 14, 15, 16, 21);
    }

    /**
     * Every module's migrations run through the one {@code tskAuthFlyway}, so a version may appear only once across all
     * modules, not just this one (auth-audit's V17 and this module's refresh-version migration once shared V17 and
     * stopped every application with both modules at startup). Reads the sibling modules' source folders directly,
     * because this module does not depend on them.
     */
    @Test
    void everyVersionIsUsedOnceAcrossAllModules() throws Exception {
        java.nio.file.Path root = java.nio.file.Path.of("..").toAbsolutePath().normalize();
        Pattern version = Pattern.compile("V(\\d+(?:_\\d+)?)__.*\\.sql");
        java.util.Map<String, String> seen = new java.util.HashMap<>();
        try (var modules = java.nio.file.Files.list(root)) {
            for (java.nio.file.Path module : modules.toList()) {
                java.nio.file.Path dir = module.resolve("src/main/resources/db/tsk-auth/migration");
                if (!java.nio.file.Files.isDirectory(dir)) continue;
                try (var files = java.nio.file.Files.list(dir)) {
                    for (java.nio.file.Path f : files.toList()) {
                        Matcher m = version.matcher(f.getFileName().toString());
                        if (!m.matches()) continue;
                        String where = module.getFileName() + "/" + f.getFileName();
                        String earlier = seen.putIfAbsent(m.group(1), where);
                        assertThat(earlier).as("version V" + m.group(1) + " in both " + earlier + " and " + where).isNull();
                    }
                }
            }
        }
        assertThat(seen).containsKeys("1", "5", "17", "21");
    }

    @Test
    void theEmailAndUsernameUniquenessIsCaseInsensitive() throws Exception {
        for (Resource r : migrations()) {
            if (!r.getFilename().startsWith("V16__")) continue;
            String sql = new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertThat(sql).contains("UNIQUE INDEX IF NOT EXISTS uq_tau_email_lower").contains("LOWER(email)")
                    .contains("UNIQUE INDEX IF NOT EXISTS uq_tau_username_lower").contains("LOWER(username)");
            return;
        }
        throw new AssertionError("V16 migration not found");
    }

    @Test
    void theNewTablesAreCreatedIdempotently() throws Exception {
        for (Resource r : migrations()) {
            String name = r.getFilename();
            if (name.startsWith("V14__") || name.startsWith("V15__") || name.startsWith("V21__")) {
                String sql = new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                assertThat(sql).as(name).containsAnyOf("IF NOT EXISTS");
            }
        }
    }
}
