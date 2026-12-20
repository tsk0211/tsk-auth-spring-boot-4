package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.id.IdAssigner;
import jakarta.persistence.EntityManager;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * UserStore backed by JPA EntityManager.
 * Works with any entity that extends JpaBaseUser — no code required in the consuming app.
 *
 * The entity name (JPA name, not class name) is configured via:
 *   tsk.auth.adapter.jpa.user-entity-name: User   ← default: TskDefaultUser
 *
 * JPQL queries work because all columns are defined on JpaBaseUser via @AttributeOverride.
 */
// The only text joined into a query is entityName, which the constructor checks against the JPA metamodel;
// every user value is a bound parameter.
@SuppressWarnings("java:S2077")
public class GenericJpaUserStore implements UserStore {

    private final EntityManager em;
    private final String entityName;
    private final IdAssigner ids;
    // Cached at construction time — avoids O(n) metamodel scan on every findById call (L-3 fix)
    private final Class<? extends BaseUser> entityClass;

    @SuppressWarnings("unchecked")
    public GenericJpaUserStore(EntityManager em, String entityName, IdAssigner ids) {
        this.em          = em;
        this.entityName  = entityName;
        this.ids = ids;
        this.entityClass = (Class<? extends BaseUser>) em.getMetamodel().getEntities().stream()
                .filter(e -> e.getName().equals(entityName))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException(
                        "[tsk-auth] JPA entity '" + entityName + "' not found in metamodel. " +
                        "Set tsk.auth.adapter.jpa.user-entity-name to match your @Entity name."))
                .getJavaType();
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<BaseUser> findById(String id) {
        return Optional.ofNullable((BaseUser) em.find(entityClass, id));
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Optional<BaseUser> findByEmail(String email) {
        List<BaseUser> r = em.createQuery(
                "SELECT u FROM " + entityName + " u WHERE LOWER(u.email) = LOWER(:email)", BaseUser.class)
                .setParameter("email", email)
                .getResultList();
        return r.isEmpty() ? Optional.empty() : Optional.of(r.get(0));
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Optional<BaseUser> findByUsername(String username) {
        List<BaseUser> r = em.createQuery(
                "SELECT u FROM " + entityName + " u WHERE LOWER(u.username) = LOWER(:username)", BaseUser.class)
                .setParameter("username", username)
                .getResultList();
        return r.isEmpty() ? Optional.empty() : Optional.of(r.get(0));
    }

    @Override
    @Transactional
    public BaseUser save(BaseUser user) {
        if (user.getId() == null) {
            ids.assign(user);
            em.persist(user);
            return user;
        }
        return em.merge(user);
    }

    @Override
    @Transactional
    public BaseUser create(BaseUser user) {
        ids.assign(user);          // keeps an id the caller already assigned
        em.persist(user);          // an existing row with this id is an error, never an overwrite
        return user;
    }

    @Override
    @Transactional(readOnly = true)
    public boolean existsByEmail(String email) {
        Long count = em.createQuery(
                "SELECT COUNT(u) FROM " + entityName + " u WHERE LOWER(u.email) = LOWER(:email)", Long.class)
                .setParameter("email", email)
                .getSingleResult();
        return count > 0;
    }

    @Override
    @Transactional(readOnly = true)
    public boolean existsByUsername(String username) {
        Long count = em.createQuery(
                "SELECT COUNT(u) FROM " + entityName + " u WHERE LOWER(u.username) = LOWER(:username)", Long.class)
                .setParameter("username", username)
                .getSingleResult();
        return count > 0;
    }

    @Override
    @Transactional(readOnly = true)
    public Set<String> findExistingUsernames(Collection<String> usernames) {
        if (usernames == null || usernames.isEmpty()) return Set.of();
        List<String> lowered = usernames.stream().map(String::toLowerCase).collect(Collectors.toList());
        List<String> found = em.createQuery(
                "SELECT LOWER(u.username) FROM " + entityName + " u WHERE LOWER(u.username) IN :usernames", String.class)
                .setParameter("usernames", lowered)
                .getResultList();
        return new HashSet<>(found);
    }

    @Override
    @Transactional
    public void deleteById(String id) {
        findById(id).ifPresent(em::remove);
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public PageResult<BaseUser> findAll(int page, int size, String query) {
        int safePage = Math.max(0, page);
        int safeSize = size <= 0 ? 20 : size;

        boolean filtered = query != null && !query.isBlank();
        String where = filtered
                ? " WHERE LOWER(u.email) LIKE :q OR LOWER(u.username) LIKE :q"
                : "";
        String like = filtered ? "%" + query.trim().toLowerCase(java.util.Locale.ROOT) + "%" : null;

        Long total = (Long) withParam(
                em.createQuery("SELECT COUNT(u) FROM " + entityName + " u" + where, Long.class),
                filtered, like).getSingleResult();

        List<BaseUser> items = withParam(
                em.createQuery("SELECT u FROM " + entityName + " u" + where + " ORDER BY u.createdAt DESC",
                        BaseUser.class),
                filtered, like)
                .setFirstResult(safePage * safeSize)
                .setMaxResults(safeSize)
                .getResultList();

        return new PageResult<>(items, safePage, safeSize, total);
    }

    private static <T> jakarta.persistence.TypedQuery<T> withParam(
            jakarta.persistence.TypedQuery<T> q, boolean filtered, String like) {
        return filtered ? q.setParameter("q", like) : q;
    }
}
