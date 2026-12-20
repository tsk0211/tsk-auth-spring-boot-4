package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.core.bloom.BloomFilter;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.UserStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Puts a {@link BloomFilter} of usernames in front of the user store's username lookups, so "is this username taken?" and
 * "sign in as this username" do not hit the database for names that were never used.
 *
 * <p>Only a "definitely not there" answer is acted on; "maybe" always goes to the database, so the filter can never make a
 * taken name look free or hide a user. Every write goes through here (the credential sign-up, social sign-up, profile
 * changes, the owner bootstrap), so the filter learns each username when it is created or changed.
 *
 * <p><b>The filter is not trusted until it has been filled</b> with the usernames that already exist ({@link #warmUp}); until
 * {@link #markReady} every question goes to the database, exactly as without a filter. Names are added <i>before</i> the
 * write, so a failed write leaves a harmless false positive and a successful one is never missed. A renamed user's old name
 * stays in the filter (a false positive, settled by the database); the database's unique key remains the real guard.
 */
public class BloomFilteredUserStore implements UserStore {

    private static final Logger log = LoggerFactory.getLogger(BloomFilteredUserStore.class);

    private final UserStore delegate;
    private final Supplier<BloomFilter> filter;
    private volatile boolean ready;
    private final AtomicLong lookupsAvoided = new AtomicLong();
    private final AtomicLong lookupsPassedOn = new AtomicLong();

    /** @param filter resolved on first use (the filter bean may depend on Redis or the database, which come up later) */
    public BloomFilteredUserStore(UserStore delegate, Supplier<BloomFilter> filter) {
        this.delegate = delegate;
        this.filter = filter;
    }

    /** The store this one wraps. */
    public UserStore delegate() { return delegate; }

    public boolean isReady() { return ready; }
    public void markReady() { this.ready = true; }

    /** Database lookups the filter made unnecessary. */
    public long lookupsAvoided() { return lookupsAvoided.get(); }
    /** Questions the filter could not settle, which went on to the database. */
    public long lookupsPassedOn() { return lookupsPassedOn.get(); }

    /** Fills the filter with every existing username, then starts trusting it. @return how many usernames were added */
    public long warmUp(int pageSize) {
        BloomFilter f = filter.get();
        if (f == null) return 0;
        long added = 0;
        for (int page = 0; ; page++) {
            PageResult<BaseUser> users = delegate.findAll(page, pageSize, null);
            if (users.items().isEmpty()) break;
            for (BaseUser user : users.items()) {
                String name = normalise(user.getUsername());
                if (name != null) {
                    f.add(name);
                    added++;
                }
            }
            if ((long) (page + 1) * pageSize >= users.total()) break;
        }
        markReady();
        log.info("[tsk-auth/bloom] Username filter {} filled with {} username(s); lookups for unknown names now skip the database.",
                f.describe(), added);
        return added;
    }

    // ── the lookups the filter answers ────────────────────────────────────────

    @Override
    public boolean existsByUsername(String username) {
        if (definitelyAbsent(username)) return false;
        return delegate.existsByUsername(username);
    }

    @Override
    public Optional<BaseUser> findByUsername(String username) {
        if (definitelyAbsent(username)) return Optional.empty();
        return delegate.findByUsername(username);
    }

    @Override
    public Set<String> findExistingUsernames(Collection<String> usernames) {
        if (!usable() || usernames == null || usernames.isEmpty()) return delegate.findExistingUsernames(usernames);
        Set<String> maybe = new LinkedHashSet<>();
        for (String candidate : usernames) {
            if (!definitelyAbsent(candidate)) maybe.add(candidate);
        }
        return maybe.isEmpty() ? Set.of() : delegate.findExistingUsernames(maybe);
    }

    // ── the writes the filter learns from ─────────────────────────────────────

    @Override
    public BaseUser save(BaseUser user) {
        remember(user);
        return delegate.save(user);
    }

    @Override
    public BaseUser create(BaseUser user) {
        remember(user);
        return delegate.create(user);
    }

    // ── everything else is the real store's business ──────────────────────────

    @Override public Optional<BaseUser> findById(String id) { return delegate.findById(id); }
    @Override public Optional<BaseUser> findByEmail(String email) { return delegate.findByEmail(email); }
    @Override public boolean existsByEmail(String email) { return delegate.existsByEmail(email); }
    @Override public void deleteById(String id) { delegate.deleteById(id); }
    @Override public PageResult<BaseUser> findAll(int page, int size, String query) { return delegate.findAll(page, size, query); }

    // ── internals ─────────────────────────────────────────────────────────────

    private boolean usable() {
        return ready && filter.get() != null;
    }

    /** True only when the filter is trusted and says the name was never added. */
    private boolean definitelyAbsent(String username) {
        String name = normalise(username);
        if (name == null || !usable()) return false;
        if (!filter.get().mightContain(name)) {
            lookupsAvoided.incrementAndGet();
            return true;
        }
        lookupsPassedOn.incrementAndGet();
        return false;
    }

    private void remember(BaseUser user) {
        String name = user == null ? null : normalise(user.getUsername());
        BloomFilter f = filter.get();
        if (name != null && f != null) f.add(name);
    }

    /** The form usernames are compared in: the stores match them case-insensitively. */
    static String normalise(String username) {
        if (username == null) return null;
        String trimmed = username.trim();
        return trimmed.isEmpty() ? null : trimmed.toLowerCase(Locale.ROOT);
    }
}
