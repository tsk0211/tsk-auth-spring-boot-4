package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;

/**
 * {@code PUT /accounts/{id}/email}: change the email address of the caller's own account, in two steps (a
 * warning first, then the change with {@code confirm} and the current password). Any id but the caller's is a 403.
 * Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/accounts/{id}/email")
public interface AccountEmailApi extends TskAuthApi {

    @PutMapping
    ResponseEntity<?> changeEmail(@PathVariable("id") String id,
                                  @jakarta.validation.Valid @RequestBody(required = false) ChangeEmailRequest req,
                                  Principal principal, HttpServletRequest request);

    record ChangeEmailRequest(
            @jakarta.validation.constraints.Size(max = 320, message = "newEmail must be at most 320 characters") String newEmail,
            @jakarta.validation.constraints.Size(max = 256, message = "password must be at most 256 characters") String password,
            Boolean confirm) {}
}
