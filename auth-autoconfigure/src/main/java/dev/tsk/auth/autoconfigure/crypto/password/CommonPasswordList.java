package dev.tsk.auth.autoconfigure.crypto.password;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Reads a list of passwords to refuse: one per line, blank lines and lines starting with {@code #} skipped, lower-cased. */
final class CommonPasswordList {

    static final String BUNDLED_LOCATION = "META-INF/tsk-auth/common-passwords.txt";

    private CommonPasswordList() {}

    /** The list shipped with tsk-auth. */
    static Set<String> bundled() {
        try (InputStream in = CommonPasswordList.class.getClassLoader().getResourceAsStream(BUNDLED_LOCATION)) {
            if (in == null) throw new IllegalStateException("Missing " + BUNDLED_LOCATION);
            return read(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static Set<String> read(InputStream in) throws IOException {
        Set<String> out = new HashSet<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                String p = line.strip();
                if (!p.isEmpty() && !p.startsWith("#")) out.add(p.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }
}
