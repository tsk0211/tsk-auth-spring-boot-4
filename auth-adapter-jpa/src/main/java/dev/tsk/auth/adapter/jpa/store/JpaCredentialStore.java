package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaUserCredential;
import dev.tsk.auth.adapter.jpa.repository.JpaUserCredentialRepository;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

public class JpaCredentialStore implements CredentialStore {

    private final JpaUserCredentialRepository repo;

    public JpaCredentialStore(JpaUserCredentialRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UserCredential> findByUserId(String userId) {
        return repo.findById(userId).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UserCredential> findByResetTokenHash(String tokenHash) {
        return repo.findByResetTokenHash(tokenHash).map(this::toDomain);
    }

    /** One conditional UPDATE, so of two requests with the same reset link only one can succeed. */
    @Override
    @Transactional
    public boolean consumeResetToken(String tokenHash, java.time.Instant now) {
        if (tokenHash == null || now == null) return false;
        return repo.consumeResetToken(tokenHash, now) == 1;
    }

    @Override
    @Transactional
    public UserCredential save(UserCredential credential) {
        JpaUserCredential entity = toEntity(credential);
        // A whole-row save must never move the TOTP replay marker backwards: the caller may hold a
        // credential read before a concurrent login advanced it. Keep whichever step is newer.
        Long stored = repo.findById(credential.getUserId()).map(JpaUserCredential::getLastUsedTotpStep).orElse(null);
        entity.setLastUsedTotpStep(newer(stored, credential.getLastUsedTotpStep()));
        return toDomain(repo.save(entity));
    }

    @Override
    @Transactional
    public boolean advanceLastUsedTotpStep(String userId, long step) {
        return repo.advanceLastUsedTotpStep(userId, step) == 1;
    }

    private static Long newer(Long a, Long b) {
        if (a == null) return b;
        if (b == null) return a;
        return Math.max(a, b);
    }

    @Override
    @Transactional
    public void deleteByUserId(String userId) {
        repo.deleteById(userId);
    }

    private UserCredential toDomain(JpaUserCredential e) {
        UserCredential c = new UserCredential(e.getUserId());
        c.setPasswordHash(e.getPasswordHash());
        c.setPinHash(e.getPinHash());
        c.setTotpSecret(e.getTotpSecret());
        c.setLastUsedTotpStep(e.getLastUsedTotpStep());
        c.setBackupCodesEncrypted(e.getBackupCodes());
        c.setResetTokenHash(e.getResetTokenHash());
        c.setResetTokenExpiresAt(e.getResetTokenExpiresAt());
        c.setResetTokenUsed(e.isResetTokenUsed());
        c.setUpdatedAt(e.getUpdatedAt());
        return c;
    }

    private JpaUserCredential toEntity(UserCredential c) {
        JpaUserCredential e = new JpaUserCredential();
        e.setUserId(c.getUserId());
        e.setPasswordHash(c.getPasswordHash());
        e.setPinHash(c.getPinHash());
        e.setTotpSecret(c.getTotpSecret());
        e.setLastUsedTotpStep(c.getLastUsedTotpStep());
        e.setBackupCodes(c.getBackupCodesEncrypted());
        e.setResetTokenHash(c.getResetTokenHash());
        e.setResetTokenExpiresAt(c.getResetTokenExpiresAt());
        e.setResetTokenUsed(c.isResetTokenUsed());
        return e;
    }
}
