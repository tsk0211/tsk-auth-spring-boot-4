package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaTokenCutoff;
import dev.tsk.auth.adapter.jpa.repository.JpaTokenCutoffRepository;
import dev.tsk.auth.core.port.TokenCutoffStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

public class JpaTokenCutoffStore implements TokenCutoffStore {

    private final JpaTokenCutoffRepository repo;

    public JpaTokenCutoffStore(JpaTokenCutoffRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<Instant> findCutoff(String userId) {
        return repo.findById(userId).map(JpaTokenCutoff::getValidAfter);
    }

    @Override
    @Transactional
    public void setCutoff(String userId, Instant cutoff) {
        JpaTokenCutoff row = repo.findById(userId).orElseGet(() -> {
            JpaTokenCutoff created = new JpaTokenCutoff();
            created.setUserId(userId);
            return created;
        });
        row.setValidAfter(cutoff.truncatedTo(ChronoUnit.MILLIS));
        repo.save(row);
    }
}
