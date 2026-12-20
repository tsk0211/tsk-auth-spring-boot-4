package dev.tsk.auth.autoconfigure.crypto.password;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code tsk.auth.password.*}: how new password and PIN hashes are written.
 * Hashes already stored keep verifying whatever these say.
 */
@ConfigurationProperties(prefix = "tsk.auth.password")
public class PasswordEncoderProperties {

    public enum Algorithm { BCRYPT, ARGON2 }

    /** Algorithm for new hashes. ARGON2 needs org.bouncycastle:bcprov-jdk18on on the classpath. */
    private Algorithm algorithm = Algorithm.BCRYPT;

    /** BCrypt cost factor, 4 to 31. Each step doubles the work. */
    private int bcryptStrength = 12;

    private final Argon2 argon2 = new Argon2();

    public Algorithm getAlgorithm() { return algorithm; }
    public void setAlgorithm(Algorithm algorithm) { this.algorithm = algorithm; }
    public int getBcryptStrength() { return bcryptStrength; }
    public void setBcryptStrength(int bcryptStrength) { this.bcryptStrength = bcryptStrength; }
    public Argon2 getArgon2() { return argon2; }

    /** Argon2id parameters. Defaults follow the OWASP minimum (19 MiB, 2 iterations, 1 lane). */
    public static class Argon2 {
        private int saltLength = 16;
        private int hashLength = 32;
        private int parallelism = 1;
        /** Memory per hash, in KiB. */
        private int memoryKib = 19 * 1024;
        private int iterations = 2;

        public int getSaltLength() { return saltLength; }
        public void setSaltLength(int saltLength) { this.saltLength = saltLength; }
        public int getHashLength() { return hashLength; }
        public void setHashLength(int hashLength) { this.hashLength = hashLength; }
        public int getParallelism() { return parallelism; }
        public void setParallelism(int parallelism) { this.parallelism = parallelism; }
        public int getMemoryKib() { return memoryKib; }
        public void setMemoryKib(int memoryKib) { this.memoryKib = memoryKib; }
        public int getIterations() { return iterations; }
        public void setIterations(int iterations) { this.iterations = iterations; }
    }
}
