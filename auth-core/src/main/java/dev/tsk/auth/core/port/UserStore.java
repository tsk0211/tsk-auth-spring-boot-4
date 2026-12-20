package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;

import java.util.Collection;
import java.util.Optional;
import java.util.Set;

/**
 * Port for user persistence. Implement this with JPA, Mongo, or anything else.
 *
 * The auth-adapter-jpa and auth-adapter-mongo modules provide default implementations.
 * If neither adapter is on the classpath, you must provide your own @Bean.
 */
public interface UserStore {

    Optional<BaseUser> findById(String id);

    Optional<BaseUser> findByEmail(String email);

    Optional<BaseUser> findByUsername(String username);

    BaseUser save(BaseUser user);

    /**
     * Inserts a brand-new record whose id was just generated. Unlike {@link #save}, which updates when
     * the id exists, this must fail rather than overwrite an existing record. The default falls back
     * to {@code save} so custom stores keep working; the JPA and Mongo adapters override it.
     */
    default BaseUser create(BaseUser user) {
        return save(user);
    }


    boolean existsByEmail(String email);

    boolean existsByUsername(String username);

    /**
     * Batch existence check — one round trip instead of one {@link #existsByUsername}
     * call per candidate. Used by the username-availability check when scoring several
     * candidate suggestions at once.
     *
     * @param usernames candidates to check (case-insensitive)
     * @return the subset that already exist, lowercased; empty if none do
     */
    Set<String> findExistingUsernames(Collection<String> usernames);

    void deleteById(String id);

    /**
     * Paged listing for admin user-management. {@code query}, when non-blank, filters by email
     * or username (case-insensitive, substring). Results are ordered by creation time.
     *
     * @param page  zero-based page index
     * @param size  page size (must be &gt; 0)
     * @param query optional email/username filter; null or blank = no filter
     */
    PageResult<BaseUser> findAll(int page, int size, String query);
}
