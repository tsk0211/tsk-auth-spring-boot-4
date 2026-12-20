package dev.tsk.auth.adapter.mongo;

import de.flapdoodle.embed.mongo.distribution.Version;
import de.flapdoodle.embed.mongo.packageresolver.Command;
import de.flapdoodle.embed.mongo.packageresolver.PlatformPackageResolver;
import de.flapdoodle.embed.process.distribution.Distribution;
import de.flapdoodle.os.CommonOS;
import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;

/**
 * Makes sure the Mongo tests have a real Mongo to run against, and <b>fails the build, never skips</b>, when they do not.
 * A skipped test says nothing about whether the Mongo code works, so a missing server must be a visible failure.
 *
 * <ol>
 *   <li><b>The embedded Mongo</b> (flapdoodle, the Mongo counterpart of H2): nothing to install. It downloads one Mongo
 *       build on first use into {@code ~/.embedmongo} and reuses it. This is the default everywhere.</li>
 *   <li><b>An explicit Mongo</b>, when {@code TSK_TEST_MONGO_URI} (or {@code -Dtsk.test.mongo.uri=...}) is set, for example
 *       {@code mongodb://localhost:27018/tsk_test}: used instead of the embedded one. Useful where the embedded build cannot
 *       be downloaded. The tests <b>drop the whole database</b> before each test, so the URI must name a database containing
 *       "test"; anything else is refused. A throwaway container works: {@code docker run -d --rm -p 127.0.0.1:27018:27017 mongo:7.0}.</li>
 * </ol>
 *
 * If the embedded Mongo does not support this operating system and no URI is given, the tests fail with that explanation
 * (upgrade {@code de.flapdoodle.embed.mongo.spring3x}, or provide a Mongo as above).
 */
public class MongoTestEnvironment implements ExecutionCondition {

    private static final Logger log = LoggerFactory.getLogger(MongoTestEnvironment.class);
    private static final String EMBEDDED_AUTOCONFIG = "de.flapdoodle.embed.mongo.spring.autoconfigure.EmbeddedMongoAutoConfiguration";

    /** Resolved once per JVM. */
    private static volatile boolean resolved;
    private static volatile String problem;

    @Override
    public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
        resolve();
        if (problem != null) throw new IllegalStateException(problem);
        return ConditionEvaluationResult.enabled("Mongo available");
    }

    private static synchronized void resolve() {
        if (resolved) return;
        String uri = setting("tsk.test.mongo.uri", "TSK_TEST_MONGO_URI");
        if (uri != null && !uri.isBlank()) {
            problem = checkExternal(uri.trim());
            if (problem == null) {
                System.setProperty("spring.data.mongodb.uri", uri.trim());
                System.setProperty("spring.autoconfigure.exclude", EMBEDDED_AUTOCONFIG);
                log.info("[tsk-auth-test] Mongo tests use the Mongo from TSK_TEST_MONGO_URI.");
            }
        } else {
            problem = checkEmbedded();
            if (problem == null) log.info("[tsk-auth-test] Mongo tests use the embedded Mongo.");
        }
        resolved = true;
    }

    private static String checkExternal(String uri) {
        String db;
        try {
            String path = URI.create(uri.replaceFirst("^mongodb(\\+srv)?://", "http://")).getPath();
            db = path == null ? "" : path.replaceFirst("^/", "");
        } catch (IllegalArgumentException e) {
            return "TSK_TEST_MONGO_URI is not a valid Mongo connection string.";
        }
        if (!db.toLowerCase().contains("test")) {
            // These tests drop the database before every test: never point them at one that might hold real data.
            return "TSK_TEST_MONGO_URI must name a database whose name contains \"test\" (for example "
                    + "mongodb://localhost:27018/tsk_test), because the Mongo tests drop the whole database before each test.";
        }
        return null;
    }

    private static String checkEmbedded() {
        try {
            new PlatformPackageResolver(Command.MongoD)
                    .packageFor(Distribution.detectFor(CommonOS.list(), Version.Main.V7_0));
            return null;
        } catch (RuntimeException | LinkageError e) {
            return "The embedded Mongo does not support this machine (" + System.getProperty("os.name") + " "
                    + System.getProperty("os.version") + "), and the Mongo tests are never skipped. Either upgrade "
                    + "de.flapdoodle.embed.mongo.spring3x in auth-adapter-mongo/pom.xml to a release that knows this operating "
                    + "system, or point the tests at a Mongo whose database name contains \"test\": "
                    + "TSK_TEST_MONGO_URI=mongodb://localhost:27018/tsk_test mvn verify (for example a throwaway one: docker run -d --rm -p 127.0.0.1:27018:27017 mongo:7.0).";
        }
    }

    private static String setting(String property, String env) {
        String v = System.getProperty(property);
        return v != null ? v : System.getenv(env);
    }
}
