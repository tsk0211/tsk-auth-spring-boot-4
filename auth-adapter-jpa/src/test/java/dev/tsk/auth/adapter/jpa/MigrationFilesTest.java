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

    /** One set of migrations for every database: nothing that only one database understands may creep back in. */
    @Test
    void migrationsUseOnlyPortableSql() throws Exception {
        java.util.regex.Pattern vendorOnly = java.util.regex.Pattern.compile(
                "TIMESTAMPTZ|JSONB|BYTEA|ON CONFLICT|::[a-z]|INDEX IF NOT EXISTS|ADD COLUMN IF NOT EXISTS|NOW\\(\\)"
                        + "|(?m)^\\s*WHERE .* IS (NOT )?NULL;", java.util.regex.Pattern.CASE_INSENSITIVE);
        for (Resource r : migrations()) {
            String sql = new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                    .replaceAll("(?m)--.*$", "");
            assertThat(vendorOnly.matcher(sql).find()).as("vendor-only SQL in " + r.getFilename()).isFalse();
        }
    }

    @Test
    void theEmailAndUsernameUniquenessIsCaseInsensitive() throws Exception {
        for (Resource r : migrations()) {
            if (!r.getFilename().startsWith("V16__")) continue;
            String sql = new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertThat(sql).contains("UNIQUE INDEX uq_tau_email_lower").contains("${tsk_lower_open}email${tsk_lower_close}")
                    .contains("UNIQUE INDEX uq_tau_username_lower").contains("${tsk_lower_open}username${tsk_lower_close}");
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
                // Tables keep IF NOT EXISTS; columns and indexes cannot, because MySQL has no such form for them.
                assertThat(sql.replace("CREATE TABLE IF NOT EXISTS", "")).as(name).doesNotContain("CREATE TABLE");
            }
        }
    }
}
