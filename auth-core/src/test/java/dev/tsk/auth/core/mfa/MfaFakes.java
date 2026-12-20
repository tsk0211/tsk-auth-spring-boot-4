package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.MfaProvider;

import java.time.Instant;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** In-memory stand-ins for the ports the MFA classes use, shared by their tests. */
final class MfaFakes {

    private MfaFakes() {}

    static final class Factors implements FactorStore {
        final Map<String, Factor> byId = new LinkedHashMap<>();

        @Override public Factor save(Factor f) { byId.put(f.getId(), copy(f)); return f; }
        @Override public Optional<Factor> findById(String id) { return Optional.ofNullable(byId.get(id)).map(Factors::copy); }
        @Override public List<Factor> findByUserId(String userId) {
            return byId.values().stream().filter(f -> userId.equals(f.getUserId())).map(Factors::copy).toList();
        }
        @Override public void deleteById(String id) { byId.remove(id); }
        @Override public void deleteByUserId(String userId) { byId.values().removeIf(f -> userId.equals(f.getUserId())); }
        @Override public boolean advanceCounter(String id, long value, Instant usedAt) {
            Factor f = byId.get(id);
            if (f == null || (f.getCounter() != null && value <= f.getCounter())) return false;
            f.setCounter(value);
            f.setLastUsedAt(usedAt);
            return true;
        }
        @Override public void touchLastUsedAt(String id, Instant usedAt) { byId.get(id).setLastUsedAt(usedAt); }

        static Factor copy(Factor f) {
            Factor c = new Factor();
            c.setId(f.getId());
            c.setUserId(f.getUserId());
            c.setType(f.getType());
            c.setStatus(f.getStatus());
            c.setLabel(f.getLabel());
            c.setData(new HashMap<>(f.getData()));
            c.setCounter(f.getCounter());
            c.setCreatedAt(f.getCreatedAt());
            c.setLastUsedAt(f.getLastUsedAt());
            return c;
        }
    }

    static final class Credentials implements CredentialStore {
        final Map<String, UserCredential> byUser = new HashMap<>();
        @Override public Optional<UserCredential> findByUserId(String id) { return Optional.ofNullable(byUser.get(id)); }
        @Override public Optional<UserCredential> findByResetTokenHash(String h) { return Optional.empty(); }
        @Override public UserCredential save(UserCredential c) { byUser.put(c.getUserId(), c); return c; }
        @Override public void deleteByUserId(String id) { byUser.remove(id); }
    }

    static final class Users implements UserStore {
        final Map<String, BaseUser> byId = new HashMap<>();
        @Override public Optional<BaseUser> findById(String id) { return Optional.ofNullable(byId.get(id)); }
        @Override public Optional<BaseUser> findByEmail(String email) { return Optional.empty(); }
        @Override public Optional<BaseUser> findByUsername(String username) { return Optional.empty(); }
        @Override public BaseUser save(BaseUser user) { byId.put(user.getId(), user); return user; }
        @Override public boolean existsByEmail(String email) { return false; }
        @Override public boolean existsByUsername(String username) { return false; }
        @Override public Set<String> findExistingUsernames(Collection<String> usernames) { return Set.of(); }
        @Override public void deleteById(String id) { byId.remove(id); }
        @Override public dev.tsk.auth.core.model.PageResult<BaseUser> findAll(int page, int size, String query) {
            throw new UnsupportedOperationException();
        }
    }

    /** Reversible, visibly-not-plain "encryption". */
    static final class Encryptor implements TotpSecretEncryptor {
        @Override public String encrypt(String raw) { return "enc(" + raw + ")"; }
        @Override public String decrypt(String enc) { return enc.substring(4, enc.length() - 1); }
    }

    /**
     * A provider with predictable answers: enrolment proof is "good"; a login code is right when it equals
     * {@code ok-<factorId>}; challenges are recorded.
     */
    static final class TestProvider implements MfaProvider {
        final String type;
        final List<String> challenged = new java.util.ArrayList<>();

        TestProvider(String type) { this.type = type; }

        @Override public String mfaType() { return type; }

        @Override public Map<String, Object> beginEnrollment(BaseUser user, Factor factor, Map<String, String> request) {
            factor.data("seed", "seed-for-" + factor.getId());
            return Map.of("seed", "shown-once");
        }

        @Override public boolean confirmEnrollment(BaseUser user, Factor factor, String proof) { return "good".equals(proof); }

        @Override public Map<String, Object> issueChallenge(BaseUser user, Factor factor, String stateId) {
            challenged.add(factor.getId());
            return Map.of("sent", true);
        }

        @Override public boolean verify(BaseUser user, Factor factor, String code, String stateId) {
            return ("ok-" + factor.getId()).equals(code);
        }
    }
}
