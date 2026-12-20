package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The account's one set of single-use backup codes, shared by every factor: a last resort when no
 * factor is at hand. Stored AES-encrypted on the user's credential record, formatted
 * {@code XXXXX-XXXXX}. Generating a new set replaces the old one; using a code removes it.
 */
public class BackupCodes {

    public static final int DEFAULT_COUNT = 10;
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    private final CredentialStore credentialStore;
    private final TotpSecretEncryptor encryptor;
    private final SecureRandom random = new SecureRandom();

    public BackupCodes(CredentialStore credentialStore, TotpSecretEncryptor encryptor) {
        this.credentialStore = credentialStore;
        this.encryptor       = encryptor;
    }

    /** Creates a fresh set, invalidating any earlier one, and returns it for one-time display. */
    public List<String> generate(String userId) {
        List<String> codes = newCodes(DEFAULT_COUNT);
        UserCredential credential = credentialStore.findByUserId(userId)
                .orElseGet(() -> new UserCredential(userId));
        credential.setBackupCodesEncrypted(encryptor.encrypt(String.join(",", codes)));
        credentialStore.save(credential);
        return codes;
    }

    /** The unused codes, or an empty list if there is no set. */
    public List<String> remaining(String userId) {
        return credentialStore.findByUserId(userId)
                .map(UserCredential::getBackupCodesEncrypted)
                .filter(s -> s != null && !s.isBlank())
                .map(s -> List.of(encryptor.decrypt(s).split(",")))
                .orElse(List.of());
    }

    public boolean exists(String userId) {
        return !remaining(userId).isEmpty();
    }

    /** Removes the whole set (the user's last factor was removed). */
    public void clear(String userId) {
        credentialStore.findByUserId(userId).ifPresent(c -> {
            if (c.getBackupCodesEncrypted() != null) {
                c.setBackupCodesEncrypted(null);
                credentialStore.save(c);
            }
        });
    }

    /** Checks {@code code} against the set; on a match removes it (single use) and returns true. */
    public boolean consume(String userId, String code) {
        if (code == null || code.isBlank()) return false;
        UserCredential cred = credentialStore.findByUserId(userId).orElse(null);
        if (cred == null || cred.getBackupCodesEncrypted() == null) return false;

        List<String> codes = new ArrayList<>(Arrays.asList(encryptor.decrypt(cred.getBackupCodesEncrypted()).split(",")));
        String normalized = code.trim().toUpperCase(java.util.Locale.ROOT).replace("-", "");
        String matched = null;
        // Compare against every code so timing does not reveal which one (or whether any) matched.
        for (String stored : codes) {
            boolean same = MessageDigest.isEqual(
                    stored.replace("-", "").getBytes(StandardCharsets.UTF_8),
                    normalized.getBytes(StandardCharsets.UTF_8));
            if (same) matched = stored;
        }
        if (matched == null) return false;

        codes.remove(matched);
        cred.setBackupCodesEncrypted(codes.isEmpty() ? null : encryptor.encrypt(String.join(",", codes)));
        credentialStore.save(cred);
        return true;
    }

    private List<String> newCodes(int count) {
        List<String> codes = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            StringBuilder sb = new StringBuilder(11);
            for (int j = 0; j < 10; j++) {
                if (j == 5) sb.append('-');
                sb.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
            }
            codes.add(sb.toString());
        }
        return codes;
    }
}
