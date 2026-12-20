package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.user.UserFieldBinder;
import dev.tsk.auth.autoconfigure.user.UserFieldException;
import dev.tsk.auth.core.account.SignInMethods;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.UsernamePolicy;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** How {@link TskAccountController} shows a profile and applies a profile change. */
final class AccountProfiles {

    private final UserStore             userStore;
    private final AuthorizationResolver authz;
    private final SignInMethods         signInMethods;
    /** Optional: the application's own user fields. Null means only the base fields. */
    private UserFieldBinder fieldBinder;

    AccountProfiles(UserStore userStore, AuthorizationResolver authz, SignInMethods signInMethods) {
        this.userStore     = userStore;
        this.authz         = authz;
        this.signInMethods = signInMethods;
    }

    void setUserFieldBinder(UserFieldBinder fieldBinder) { this.fieldBinder = fieldBinder; }

    /** Applies the requested changes to {@code user}, adding each changed field's name. The error answer, or null. */
    ResponseEntity<?> apply(BaseUser user, AccountApi.UpdateProfileRequest req, List<String> changedFields) {

        // Username format + uniqueness check — exclude the current user from the lookup
        if (req.getUsername() != null) {
            String trimmed = req.getUsername().trim();
            if (!trimmed.isEmpty()) {
                if (!UsernamePolicy.isValid(trimmed)) {
                    return ResponseEntity.badRequest()
                            .body(AccountResponses.errorBody("Username must be 3-30 characters and contain only letters, numbers, underscores, or dots"));
                }
                // Same username as before (possibly differing only in case) is a no-op, not a conflict.
                boolean sameAsCurrent = trimmed.equalsIgnoreCase(user.getUsername());
                if (!sameAsCurrent && userStore.existsByUsername(trimmed)) {
                    return ResponseEntity.status(HttpStatus.CONFLICT)
                            .body(AccountResponses.errorBody("Username is already taken"));
                }
                if (!trimmed.equals(user.getUsername())) changedFields.add("username");
                user.setUsername(trimmed);
            } else {
                if (user.getUsername() != null) changedFields.add("username");
                user.setUsername(null);  // allow clearing username
            }
        }

        if (req.getPhone() != null) {
            String p = req.getPhone().trim();
            String newPhone = p.isEmpty() ? null : p;
            if (!Objects.equals(newPhone, user.getPhoneNumber())) {
                changedFields.add("phone");
                // Verification belongs to the number that was verified, not to the account: a new number is unverified
                // (it would otherwise ride the old flag into the phone_number_verified token claim).
                user.setPhoneVerified(false);
            }
            user.setPhoneNumber(newPhone);
        }

        if (fieldBinder != null) {
            try {
                changedFields.addAll(fieldBinder.onUpdate(user, req.getCustomFields()));
            } catch (UserFieldException e) {
                return ResponseEntity.badRequest().body(e.body());
            }
        }
        return null;
    }

    Map<String, Object> view(BaseUser user) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id",            user.getId());
        map.put("email",         user.getEmail());
        map.put("username",      user.getUsername());
        map.put("name",          user.getName());
        map.put("avatar",        user.getAvatar());
        map.put("phoneNumber",   user.getPhoneNumber());
        map.put("status",        user.getStatus());
        map.put("providers",     signInMethods.of(user.getId()));
        map.put("emailVerified", user.isEmailVerified());
        map.put("phoneVerified", user.isPhoneVerified());
        map.put("mfaEnabled",    user.isMfaEnabled());
        map.put("mfaType",       user.getMfaType());
        String role = authz.effectiveRole(user);
        map.put("role",          role);
        map.put("permissions",   authz.effectivePermissions(user, role));
        map.put("createdAt",     user.getCreatedAt());
        map.put("lastLoginAt",   user.getLastLoginAt());
        // the application's own fields (never the ones marked @Sensitive)
        if (fieldBinder != null) map.putAll(fieldBinder.read(user));
        return map;
    }
}
