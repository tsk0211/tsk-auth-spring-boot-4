package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoEmailTemplate;
import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.model.EmailTemplateRecord.Status;
import dev.tsk.auth.core.port.EmailTemplateStore;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoEmailTemplateStore implements EmailTemplateStore {

    private final MongoTemplate mongo;

    public MongoEmailTemplateStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Optional<EmailTemplateRecord> findPublished(String key) {
        return byStatus(key, Status.PUBLISHED).map(this::toDomain);
    }

    @Override
    public Optional<EmailTemplateRecord> findDraft(String key) {
        return byStatus(key, Status.DRAFT).map(this::toDomain);
    }

    @Override
    public Optional<EmailTemplateRecord> findVersion(String key, int version) {
        return Optional.ofNullable(mongo.findById(MongoEmailTemplate.idOf(key, version), MongoEmailTemplate.class)).map(this::toDomain);
    }

    @Override
    public List<EmailTemplateRecord> findAllVersions(String key) {
        return allVersions(key).stream().map(this::toDomain).toList();
    }

    @Override
    public EmailTemplateRecord saveDraft(String key, String subject, String html, String text, String actor, Instant at) {
        Instant when = at.truncatedTo(ChronoUnit.MILLIS);
        MongoEmailTemplate existing = byStatus(key, Status.DRAFT).orElse(null);
        int version = existing != null ? existing.version()
                : allVersions(key).stream().mapToInt(MongoEmailTemplate::version).max().orElse(0) + 1;
        return toDomain(mongo.save(new MongoEmailTemplate(MongoEmailTemplate.idOf(key, version), key, version,
                Status.DRAFT.name(), subject, html, text, actor, when, null, null)));
    }

    @Override
    public Optional<EmailTemplateRecord> publish(String key, int version, String actor, Instant at) {
        MongoEmailTemplate target = mongo.findById(MongoEmailTemplate.idOf(key, version), MongoEmailTemplate.class);
        if (target == null) return Optional.empty();
        byStatus(key, Status.PUBLISHED).filter(current -> !current.id().equals(target.id())).ifPresent(current ->
                mongo.save(withStatus(current, Status.ARCHIVED, current.publishedBy(), current.publishedAt())));
        return Optional.of(toDomain(mongo.save(withStatus(target, Status.PUBLISHED, actor, at.truncatedTo(ChronoUnit.MILLIS)))));
    }

    @Override
    public boolean unpublish(String key) {
        Optional<MongoEmailTemplate> current = byStatus(key, Status.PUBLISHED);
        current.ifPresent(c -> mongo.save(withStatus(c, Status.ARCHIVED, c.publishedBy(), c.publishedAt())));
        return current.isPresent();
    }

    @Override
    public boolean deleteDraft(String key) {
        Optional<MongoEmailTemplate> draft = byStatus(key, Status.DRAFT);
        draft.ifPresent(mongo::remove);
        return draft.isPresent();
    }

    private Optional<MongoEmailTemplate> byStatus(String key, Status status) {
        return Optional.ofNullable(mongo.findOne(
                Query.query(where("templateKey").is(key).and("status").is(status.name())), MongoEmailTemplate.class));
    }

    private List<MongoEmailTemplate> allVersions(String key) {
        return mongo.find(Query.query(where("templateKey").is(key)).with(Sort.by(Sort.Direction.DESC, "version")),
                MongoEmailTemplate.class);
    }

    private static MongoEmailTemplate withStatus(MongoEmailTemplate t, Status status, String publishedBy, Instant publishedAt) {
        return new MongoEmailTemplate(t.id(), t.templateKey(), t.version(), status.name(), t.subject(), t.html(),
                t.bodyText(), t.updatedBy(), t.updatedAt(), publishedBy, publishedAt);
    }

    private EmailTemplateRecord toDomain(MongoEmailTemplate d) {
        EmailTemplateRecord r = new EmailTemplateRecord();
        r.setKey(d.templateKey());
        r.setVersion(d.version());
        r.setStatus(Status.valueOf(d.status()));
        r.setSubject(d.subject());
        r.setHtml(d.html());
        r.setText(d.bodyText());
        r.setUpdatedBy(d.updatedBy());
        r.setUpdatedAt(d.updatedAt());
        r.setPublishedBy(d.publishedBy());
        r.setPublishedAt(d.publishedAt());
        return r;
    }
}
