package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaEmailTemplate;
import dev.tsk.auth.adapter.jpa.repository.JpaEmailTemplateRepository;
import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.model.EmailTemplateRecord.Status;
import dev.tsk.auth.core.port.EmailTemplateStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

public class JpaEmailTemplateStore implements EmailTemplateStore {

    private final JpaEmailTemplateRepository repo;

    public JpaEmailTemplateStore(JpaEmailTemplateRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EmailTemplateRecord> findPublished(String key) {
        return repo.findFirstByTemplateKeyAndStatus(key, Status.PUBLISHED.name()).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EmailTemplateRecord> findDraft(String key) {
        return repo.findFirstByTemplateKeyAndStatus(key, Status.DRAFT.name()).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EmailTemplateRecord> findVersion(String key, int version) {
        return repo.findById(JpaEmailTemplate.idOf(key, version)).map(this::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<EmailTemplateRecord> findAllVersions(String key) {
        return repo.findByTemplateKeyOrderByVersionDesc(key).stream().map(this::toDomain).toList();
    }

    @Override
    @Transactional
    public EmailTemplateRecord saveDraft(String key, String subject, String html, String text, String actor, Instant at) {
        JpaEmailTemplate draft = repo.findFirstByTemplateKeyAndStatus(key, Status.DRAFT.name()).orElse(null);
        if (draft == null) {
            int next = repo.findByTemplateKeyOrderByVersionDesc(key).stream().mapToInt(JpaEmailTemplate::getVersion).max().orElse(0) + 1;
            draft = new JpaEmailTemplate();
            draft.setId(JpaEmailTemplate.idOf(key, next));
            draft.setTemplateKey(key);
            draft.setVersion(next);
            draft.setStatus(Status.DRAFT.name());
        }
        draft.setSubject(subject);
        draft.setHtml(html);
        draft.setBodyText(text);
        draft.setUpdatedBy(actor);
        draft.setUpdatedAt(at.truncatedTo(ChronoUnit.MILLIS));
        return toDomain(repo.save(draft));
    }

    @Override
    @Transactional
    public Optional<EmailTemplateRecord> publish(String key, int version, String actor, Instant at) {
        Optional<JpaEmailTemplate> target = repo.findById(JpaEmailTemplate.idOf(key, version));
        if (target.isEmpty()) return Optional.empty();
        JpaEmailTemplate t = target.get();
        repo.findFirstByTemplateKeyAndStatus(key, Status.PUBLISHED.name())
                .filter(current -> !current.getId().equals(t.getId()))
                .ifPresent(current -> {
                    current.setStatus(Status.ARCHIVED.name());
                    repo.saveAndFlush(current);
                });
        t.setStatus(Status.PUBLISHED.name());
        t.setPublishedBy(actor);
        t.setPublishedAt(at.truncatedTo(ChronoUnit.MILLIS));
        return Optional.of(toDomain(repo.save(t)));
    }

    @Override
    @Transactional
    public boolean unpublish(String key) {
        Optional<JpaEmailTemplate> current = repo.findFirstByTemplateKeyAndStatus(key, Status.PUBLISHED.name());
        current.ifPresent(c -> {
            c.setStatus(Status.ARCHIVED.name());
            repo.save(c);
        });
        return current.isPresent();
    }

    @Override
    @Transactional
    public boolean deleteDraft(String key) {
        Optional<JpaEmailTemplate> draft = repo.findFirstByTemplateKeyAndStatus(key, Status.DRAFT.name());
        draft.ifPresent(repo::delete);
        return draft.isPresent();
    }

    private EmailTemplateRecord toDomain(JpaEmailTemplate e) {
        EmailTemplateRecord r = new EmailTemplateRecord();
        r.setKey(e.getTemplateKey());
        r.setVersion(e.getVersion());
        r.setStatus(Status.valueOf(e.getStatus()));
        r.setSubject(e.getSubject());
        r.setHtml(e.getHtml());
        r.setText(e.getBodyText());
        r.setUpdatedBy(e.getUpdatedBy());
        r.setUpdatedAt(e.getUpdatedAt());
        r.setPublishedBy(e.getPublishedBy());
        r.setPublishedAt(e.getPublishedAt());
        return r;
    }
}
