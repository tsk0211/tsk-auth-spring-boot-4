package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaSigningKey;
import dev.tsk.auth.adapter.jpa.repository.JpaSigningKeyRepository;
import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.SigningKeyStore;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

public class JpaSigningKeyStore implements SigningKeyStore {

    private final JpaSigningKeyRepository repo;

    public JpaSigningKeyStore(JpaSigningKeyRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional
    public SigningKey save(SigningKey key) {
        return toDomain(repo.save(toEntity(key)));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<SigningKey> findActiveByType(String keyType) {
        return repo.findActiveByKeyType(keyType).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<SigningKey> findAllByType(String keyType) {
        return repo.findAllByKeyType(keyType).stream()
                .map(this::toDomain)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<SigningKey> findByKid(String kid) {
        return repo.findById(kid).map(this::toDomain);
    }

    @Override
    @Transactional
    public void markRetiring(String kid) {
        repo.markRetiring(kid);
    }

    @Override
    @Transactional
    public void deleteByKid(String kid) {
        repo.deleteById(kid);
    }

    private SigningKey toDomain(JpaSigningKey e) {
        SigningKey k = new SigningKey();
        k.setKid(e.getKid());
        k.setKeyType(e.getKeyType());
        k.setStatus(e.getStatus());
        k.setAlgorithm(e.getAlgorithm());
        k.setEncryptedKeyMaterial(e.getEncryptedKeyMaterial());
        k.setPublicKeyPem(e.getPublicKeyPem());
        k.setCreatedAt(e.getCreatedAt());
        k.setExpiresAt(e.getExpiresAt());
        return k;
    }

    private JpaSigningKey toEntity(SigningKey k) {
        JpaSigningKey e = new JpaSigningKey();
        e.setKid(k.getKid());
        e.setKeyType(k.getKeyType());
        e.setStatus(k.getStatus());
        e.setAlgorithm(k.getAlgorithm());
        e.setEncryptedKeyMaterial(k.getEncryptedKeyMaterial());
        e.setPublicKeyPem(k.getPublicKeyPem());
        e.setCreatedAt(k.getCreatedAt());
        e.setExpiresAt(k.getExpiresAt());
        return e;
    }
}
