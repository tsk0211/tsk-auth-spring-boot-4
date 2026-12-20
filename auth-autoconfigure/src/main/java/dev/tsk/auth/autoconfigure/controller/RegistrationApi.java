package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.validation.StrongPassword;
import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * {@code POST /accounts}: creates a local account. Public (the caller has no account yet).
 *
 * Intentionally minimal: email and password are mandatory, username and phone optional. An app that needs more
 * fields registers its own implementation of this interface and calls {@code RegistrationService}.
 *
 * <pre>
 *   201 Created   Location: {base}/accounts/{id}
 *   400           missing or invalid fields
 *   409           email or username already in use
 *   429           too many sign-ups from this address (Retry-After says when to try again)
 * </pre>
 */
@RequestMapping("/accounts")
public interface RegistrationApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> register(@Valid @RequestBody RegisterRequest req, jakarta.servlet.http.HttpServletRequest request);

    class RegisterRequest {
        @NotBlank(message = "email is required")
        @Size(max = 320, message = "email must be at most 320 characters")
        private String email;
        /** Format (3-30 chars, letters/digits/_/.) is checked by the registration service; this only bounds the input. */
        @Size(max = 100, message = "username must be at most 100 characters")
        private String username;
        @NotBlank(message = "password is required")
        @StrongPassword
        private String password;
        @Size(max = 30, message = "phone must be at most 30 characters")
        private String phone;

        public String getEmail()    { return email; }
        public void   setEmail(String v) { this.email = v; }

        public String getUsername() { return username; }
        public void   setUsername(String v) { this.username = v; }

        public String getPassword() { return password; }
        public void   setPassword(String v) { this.password = v; }

        public String getPhone()    { return phone; }
        public void   setPhone(String v) { this.phone = v; }

        /**
         * Every other JSON field of the request, kept for the application's own user fields. The developer never sees
         * this map: tsk-auth converts each entry to the type of the matching field of their user class, validates it,
         * and drops anything that is not a writable custom field.
         */
        private final java.util.Map<String, Object> customFields = new java.util.LinkedHashMap<>();

        @com.fasterxml.jackson.annotation.JsonAnySetter
        public void putCustomField(String name, Object value) { customFields.put(name, value); }

        @com.fasterxml.jackson.annotation.JsonIgnore
        public java.util.Map<String, Object> getCustomFields() { return customFields; }
    }
}
