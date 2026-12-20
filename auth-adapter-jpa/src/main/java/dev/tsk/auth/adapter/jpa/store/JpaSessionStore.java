package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaAuthSession;
import dev.tsk.auth.adapter.jpa.repository.JpaAuthSessionRepository;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.port.SessionStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

public class JpaSessionStore implements SessionStore {

    private final JpaAuthSessionRepository repo;

    public JpaSessionStore(JpaAuthSessionRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional
    public AuthSessionModel save(AuthSessionModel session) {
        JpaAuthSession entity = toEntity(session);
        return toDomain(repo.save(entity));
    }

    @Override
    @Transactional
    public AuthSessionModel create(AuthSessionModel session) {
        JpaAuthSession entity = toEntity(session);
        if (entity.getId() != null && repo.existsById(entity.getId())) {
            throw new IllegalStateException("A session with id " + entity.getId() + " already exists");
        }
        return toDomain(repo.save(entity));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<AuthSessionModel> findById(String id) {
        return repo.findById(id).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuthSessionModel> findAllByUserId(String userId) {
        return repo.findAllActiveByUserId(userId, Instant.now())
                .stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    @Transactional
    public void revokeAllByUserId(String userId) {
        repo.revokeAllByUserId(userId, Instant.now());
    }

    @Override
    @Transactional
    public void revokeById(String id) {
        // Targeted UPDATE — never reads the row first, so a concurrent revoke() or save()
        // on other fields cannot cause a stale overwrite.
        repo.revokeById(id, Instant.now());
    }

    @Override
    @Transactional
    public void revokeAllByUserIdExcept(String userId, String currentSessionId) {
        repo.revokeAllByUserIdExcept(userId, currentSessionId, Instant.now());
    }

    @Override
    @Transactional
    public void touchLastActiveAt(String sessionId, Instant lastActiveAt) {
        repo.updateLastActiveAt(sessionId, lastActiveAt);
    }

    @Override
    @Transactional
    public void updateGeolocation(String sessionId, String geolocationJson) {
        repo.updateGeolocation(sessionId, geolocationJson);
    }

    @Override
    @Transactional
    public boolean recordRotation(String sessionId, Instant newExpiresAt, long refreshTtlMs, Instant now) {
        return repo.recordRotation(sessionId, newExpiresAt, refreshTtlMs, now) == 1;
    }

    @Override
    public boolean supportsRefreshVersions() {
        return true;
    }

    @Override
    @Transactional
    public boolean advanceRefreshVersion(String sessionId, long presentedVersion) {
        return repo.advanceRefreshVersion(sessionId, presentedVersion, presentedVersion + 1, Instant.now()) == 1;
    }

    @Override
    @Transactional
    public boolean wasRefreshVersionAdvancedSince(String sessionId, long presentedVersion, Instant since) {
        return repo.touchIfAdvancedSince(sessionId, presentedVersion + 1, since, Instant.now()) == 1;
    }

    private AuthSessionModel toDomain(JpaAuthSession e) {
        AuthSessionModel m = new AuthSessionModel();
        m.setId(e.getId());
        m.setUserId(e.getUserId());
        m.setExpiresAt(e.getExpiresAt());
        m.setRevoked(e.isRevoked());
        m.setDeviceInfo(e.getDeviceInfo());
        m.setIpAddress(e.getIpAddress());
        m.setCreatedAt(e.getCreatedAt());
        m.setRotatedAt(e.getRotatedAt());
        m.setLastActiveAt(e.getLastActiveAt());
        m.setGeolocationData(e.getGeolocationData());
        m.setRefreshTtlMs(e.getRefreshTtlMs());
        return m;
    }

    private JpaAuthSession toEntity(AuthSessionModel m) {
        JpaAuthSession e = new JpaAuthSession();
        if (m.getId() != null) e.setId(m.getId());
        e.setUserId(m.getUserId());
        e.setExpiresAt(m.getExpiresAt());
        e.setRevoked(m.isRevoked());
        e.setDeviceInfo(m.getDeviceInfo());
        e.setIpAddress(m.getIpAddress());
        e.setRotatedAt(m.getRotatedAt());
        e.setLastActiveAt(m.getLastActiveAt());
        e.setGeolocationData(m.getGeolocationData());
        e.setRefreshTtlMs(m.getRefreshTtlMs());
        return e;
    }
}
