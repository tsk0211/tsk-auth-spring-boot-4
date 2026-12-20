package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaEmailVerificationToken;
import dev.tsk.auth.adapter.jpa.repository.JpaEmailVerificationTokenRepository;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.port.EmailVerificationStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

public class JpaEmailVerificationStore implements EmailVerificationStore {

    private final JpaEmailVerificationTokenRepository repo;

    public JpaEmailVerificationStore(JpaEmailVerificationTokenRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional
    public EmailVerificationToken save(EmailVerificationToken token) {
        return toDomain(repo.save(toEntity(token)));
    }

    @Override
    @Transactional
    public EmailVerificationToken create(EmailVerificationToken token) {
        JpaEmailVerificationToken entity = toEntity(token);
        if (entity.getId() != null && repo.existsById(entity.getId())) {
            throw new IllegalStateException("A verification token with id " + entity.getId() + " already exists");
        }
        return toDomain(repo.save(entity));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EmailVerificationToken> findByTokenHash(String tokenHash) {
        if (tokenHash == null) return Optional.empty();
        return repo.findByTokenHash(tokenHash).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EmailVerificationToken> findActiveByUserId(String userId) {
        return repo.findFirstByUserIdAndPurposeAndConsumedAtIsNullOrderByCreatedAtDesc(
                userId, EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION).map(this::toDomain);
    }

    @Override
    @Transactional
    public void invalidateForUser(String userId) {
        repo.invalidateForUser(userId, EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now());
    }

    @Override
    @Transactional
    public int incrementAttempts(String id) {
        if (repo.incrementAttempts(id) == 0) return Integer.MAX_VALUE; // token vanished: treat as burned
        return repo.findAttempts(id).orElse(Integer.MAX_VALUE);
    }

    @Override
    @Transactional
    public boolean markUsed(String id) {
        return repo.markUsed(id, now()) == 1;
    }

    @Override
    @Transactional
    public int deleteExpiredBefore(Instant cutoff) {
        return repo.deleteExpiredBefore(cutoff);
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.MILLIS);
    }

    private EmailVerificationToken toDomain(JpaEmailVerificationToken e) {
        EmailVerificationToken t = new EmailVerificationToken();
        t.setId(e.getId());
        t.setUserId(e.getUserId());
        t.setEmail(e.getEmail());
        t.setPurpose(e.getPurpose());
        t.setTokenHash(e.getTokenHash());
        t.setCodeHash(e.getCodeHash());
        t.setCreatedAt(e.getCreatedAt());
        t.setExpiresAt(e.getExpiresAt());
        t.setCodeExpiresAt(e.getCodeExpiresAt());
        t.setAttempts(e.getAttempts());
        t.setConsumedAt(e.getConsumedAt());
        return t;
    }

    private JpaEmailVerificationToken toEntity(EmailVerificationToken t) {
        JpaEmailVerificationToken e = new JpaEmailVerificationToken();
        e.setId(t.getId());
        e.setUserId(t.getUserId());
        e.setEmail(t.getEmail());
        e.setPurpose(t.getPurpose());
        e.setTokenHash(t.getTokenHash());
        e.setCodeHash(t.getCodeHash());
        e.setCreatedAt(t.getCreatedAt() != null ? t.getCreatedAt() : now());
        e.setExpiresAt(t.getExpiresAt());
        e.setCodeExpiresAt(t.getCodeExpiresAt());
        e.setAttempts(t.getAttempts());
        e.setConsumedAt(t.getConsumedAt());
        return e;
    }
}
