package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.validation.StrongPassword;
import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;

/**
 * The signed-in user's own account: profile, password, PIN and the sign-in methods they have. The id in the
 * path is the caller's own id (the one login returned); any other id is a 403. There is no {@code /me}.
 *
 * <pre>
 *   GET    /accounts/{id}              the profile
 *   PATCH  /accounts/{id}              change username and/or phone (only the fields sent)
 *   DELETE /accounts/{id}              delete the account and clear the session cookies
 *   PUT    /accounts/{id}/password     change the password
 *   PUT    /accounts/{id}/pin          set or change the PIN
 *   POST   /accounts/{id}/credentials  first password (and PIN) for an account that has none
 *   GET    /accounts/{id}/credentials  which sign-in methods the account has
 * </pre>
 *
 * Replace the behaviour by registering a bean that implements this interface: the default
 * ({@link TskAccountController}) backs off.
 */
@RequestMapping("/accounts/{id}")
public interface AccountApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> get(@PathVariable("id") String id, Principal principal);

    @PatchMapping
    ResponseEntity<?> update(@PathVariable("id") String id, @Valid @RequestBody UpdateProfileRequest body,
                             Principal principal, HttpServletRequest request);

    /**
     * Deletes the account. Needs the account's password in the body, or, for an account without one (social sign-in
     * only), a current second-factor code in {@code X-Step-Up-Code}: a stolen access token alone must not be able to do this.
     */
    @DeleteMapping
    ResponseEntity<?> delete(@PathVariable("id") String id,
                             @Valid @RequestBody(required = false) DeleteAccountRequest body,
                             Principal principal, HttpServletResponse response, HttpServletRequest request);

    @PutMapping("/password")
    ResponseEntity<?> changePassword(@PathVariable("id") String id, @Valid @RequestBody ChangePasswordRequest body,
                                     Principal principal, HttpServletRequest request);

    @PutMapping("/pin")
    ResponseEntity<?> changePin(@PathVariable("id") String id, @Valid @RequestBody ChangePinRequest body,
                                Principal principal, HttpServletRequest request);

    @PostMapping("/credentials")
    ResponseEntity<?> setUpCredentials(@PathVariable("id") String id, @Valid @RequestBody SetupCredentialRequest body,
                                       Principal principal, HttpServletRequest request);

    @GetMapping("/credentials")
    ResponseEntity<?> credentials(@PathVariable("id") String id, Principal principal);

    // ── Request bodies ────────────────────────────────────────────────────────

    class DeleteAccountRequest {
        @Size(max = 256, message = "password must be at most 256 characters")
        private String password;

        public String getPassword() { return password; }
        public void   setPassword(String v) { this.password = v; }
    }

    class UpdateProfileRequest {
        @Size(max = 100, message = "username must be at most 100 characters")
        private String username;
        @Size(max = 30, message = "phone must be at most 30 characters")
        private String phone;

        public String getUsername() { return username; }
        public void   setUsername(String v) { this.username = v; }

        public String getPhone()    { return phone; }
        public void   setPhone(String v) { this.phone = v; }

        /** Every other JSON field: the application's own user fields (see {@code RegisterRequest#customFields}). */
        private final java.util.Map<String, Object> customFields = new java.util.LinkedHashMap<>();

        @com.fasterxml.jackson.annotation.JsonAnySetter
        public void putCustomField(String name, Object value) { customFields.put(name, value); }

        @com.fasterxml.jackson.annotation.JsonIgnore
        public java.util.Map<String, Object> getCustomFields() { return customFields; }
    }

    class ChangePasswordRequest {
        @NotBlank(message = "currentPassword is required")
        @Size(max = 256, message = "currentPassword must be at most 256 characters")
        private String currentPassword;
        @NotBlank(message = "newPassword is required")
        @StrongPassword
        private String newPassword;

        public String getCurrentPassword() { return currentPassword; }
        public void   setCurrentPassword(String v) { this.currentPassword = v; }

        public String getNewPassword() { return newPassword; }
        public void   setNewPassword(String v) { this.newPassword = v; }
    }

    class SetupCredentialRequest {
        @NotBlank(message = "password is required")
        @StrongPassword
        private String password;
        @Pattern(regexp = "^$|\\d{4,8}", message = "pin must be 4-8 digits")
        private String pin;   // optional, 4–8 digits

        public String getPassword() { return password; }
        public void   setPassword(String v) { this.password = v; }

        public String getPin() { return pin; }
        public void   setPin(String v) { this.pin = v; }
    }

    class ChangePinRequest {
        @Size(max = 16, message = "currentPin must be at most 16 characters")
        private String currentPin;  // required only if a PIN is already set
        @NotBlank(message = "newPin is required")
        @Pattern(regexp = "\\d{4,8}", message = "newPin must be 4-8 digits")
        private String newPin;

        public String getCurrentPin() { return currentPin; }
        public void   setCurrentPin(String v) { this.currentPin = v; }

        public String getNewPin() { return newPin; }
        public void   setNewPin(String v) { this.newPin = v; }
    }
}
