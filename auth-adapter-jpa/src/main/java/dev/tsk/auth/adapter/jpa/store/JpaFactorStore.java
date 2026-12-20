package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaFactor;
import dev.tsk.auth.adapter.jpa.repository.JpaFactorRepository;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.FactorStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;

public class JpaFactorStore implements FactorStore {

    private final JpaFactorRepository repo;

    public JpaFactorStore(JpaFactorRepository repo) {
        this.repo = repo;
    }

    @Override
    public Factor save(Factor factor) {
        return toDomain(repo.save(toEntity(factor)));
    }

    @Override
    @Transactional
    public Factor create(Factor factor) {
        JpaFactor entity = toEntity(factor);
        if (entity.getId() != null && repo.existsById(entity.getId())) {
            throw new IllegalStateException("A factor with id " + entity.getId() + " already exists");
        }
        return toDomain(repo.save(entity));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<Factor> findById(String id) {
        return repo.findById(id).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<Factor> findByUserId(String userId) {
        return repo.findByUserIdOrderByCreatedAtAsc(userId).stream().map(this::toDomain).toList();
    }

    @Override
    @Transactional
    public void deleteById(String id) {
        repo.deleteById(id);
    }

    @Override
    @Transactional
    public void deleteByUserId(String userId) {
        repo.deleteByUserId(userId);
    }

    @Override
    @Transactional
    public boolean advanceCounter(String id, long value, Instant usedAt) {
        return repo.advanceCounter(id, value, usedAt) == 1;
    }

    @Override
    @Transactional
    public void touchLastUsedAt(String id, Instant usedAt) {
        repo.touchLastUsedAt(id, usedAt);
    }

    private Factor toDomain(JpaFactor e) {
        Factor f = new Factor();
        f.setId(e.getId());
        f.setUserId(e.getUserId());
        f.setType(e.getType());
        f.setStatus(FactorStatus.valueOf(e.getStatus()));
        f.setLabel(e.getLabel());
        f.setData(e.getData() != null ? new HashMap<>(e.getData()) : null);
        f.setCounter(e.getCounter());
        f.setCreatedAt(e.getCreatedAt());
        f.setLastUsedAt(e.getLastUsedAt());
        return f;
    }

    private JpaFactor toEntity(Factor f) {
        JpaFactor e = new JpaFactor();
        e.setId(f.getId());
        e.setUserId(f.getUserId());
        e.setType(f.getType());
        e.setStatus(f.getStatus().name());
        e.setLabel(f.getLabel());
        e.setData(new HashMap<>(f.getData()));
        e.setCounter(f.getCounter());
        e.setCreatedAt(f.getCreatedAt());
        e.setLastUsedAt(f.getLastUsedAt());
        return e;
    }
}
