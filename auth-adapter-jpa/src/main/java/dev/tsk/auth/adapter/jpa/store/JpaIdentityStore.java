package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaLinkedIdentity;
import dev.tsk.auth.adapter.jpa.repository.JpaLinkedIdentityRepository;
import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.port.IdentityStore;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

public class JpaIdentityStore implements IdentityStore {

    private final JpaLinkedIdentityRepository repo;

    public JpaIdentityStore(JpaLinkedIdentityRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<String> findUserId(String provider, String providerId) {
        return repo.findById(new JpaLinkedIdentity.Key(provider, providerId)).map(JpaLinkedIdentity::getUserId);
    }

    @Override
    @Transactional(readOnly = true)
    public List<LinkedIdentity> findByUserId(String userId) {
        return repo.findByUserIdOrderByLinkedAtAsc(userId).stream().map(JpaIdentityStore::toDomain).toList();
    }

    /**
     * Not {@code @Transactional} on purpose: the unique key is what decides a race, and a violation inside a
     * surrounding transaction would mark it rollback-only before the winner can be read back.
     */
    @Override
    public LinkedIdentity link(String userId, String provider, String providerId) {
        var key = new JpaLinkedIdentity.Key(provider, providerId);
        Optional<JpaLinkedIdentity> existing = repo.findById(key);
        if (existing.isPresent()) return sameUserOrConflict(existing.get(), userId);

        JpaLinkedIdentity e = new JpaLinkedIdentity();
        e.setProvider(provider);
        e.setProviderId(providerId);
        e.setUserId(userId);
        e.setLinkedAt(Instant.now().truncatedTo(ChronoUnit.MILLIS));
        try {
            return toDomain(repo.saveAndFlush(e));
        } catch (DataIntegrityViolationException raced) {
            return sameUserOrConflict(repo.findById(key).orElseThrow(() -> raced), userId);
        }
    }

    @Override
    @Transactional
    public void deleteByUserId(String userId) {
        repo.deleteByUserId(userId);
    }

    private static LinkedIdentity sameUserOrConflict(JpaLinkedIdentity found, String userId) {
        if (!found.getUserId().equals(userId)) {
            throw new IdentityConflictException(found.getProvider(), found.getProviderId());
        }
        return toDomain(found);
    }

    private static LinkedIdentity toDomain(JpaLinkedIdentity e) {
        return new LinkedIdentity(e.getUserId(), e.getProvider(), e.getProviderId(), e.getLinkedAt());
    }
}
