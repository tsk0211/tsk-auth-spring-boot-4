package dev.tsk.auth.notifications.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;

/**
 * The signed-in user's notifications and notification preferences. The user is always the bearer token's subject:
 * there is no user id in any path, so one user can never read or change another's.
 *
 * <pre>
 *   GET    /notifications                       my notifications, newest first  ?limit&amp;offset&amp;read=true|false
 *   GET    /notifications?scope=platform        platform announcements (visible to everyone signed in)
 *   PATCH  /notifications/{id}                  {"read": true}   mark one read
 *   PATCH  /notifications?state=unread          {"read": true}   mark every unread one read
 *   GET    /notifications/preferences           my email threshold
 *   PUT    /notifications/preferences           {"emailMinSeverity": "LOW" | "MEDIUM" | "CRITICAL"}
 *   DELETE /notifications/preferences           back to the server default
 * </pre>
 *
 * Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/notifications")
public interface NotificationApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> list(Principal principal,
                           @RequestParam(defaultValue = "20") int limit,
                           @RequestParam(defaultValue = "0") int offset,
                           @RequestParam(required = false) Boolean read,
                           @RequestParam(required = false) String scope);

    @PatchMapping("/{notificationId}")
    ResponseEntity<?> markRead(@PathVariable("notificationId") String notificationId,
                               @Valid @RequestBody MarkReadRequest body, Principal principal);

    @PatchMapping(params = "state")
    ResponseEntity<?> markAllRead(@RequestParam("state") String state, @Valid @RequestBody MarkReadRequest body,
                                  Principal principal);

    @GetMapping("/preferences")
    ResponseEntity<?> getPreferences(Principal principal);

    @PutMapping("/preferences")
    ResponseEntity<?> updatePreferences(@Valid @RequestBody UpdatePreferencesRequest req, Principal principal);

    @DeleteMapping("/preferences")
    ResponseEntity<?> resetPreferences(Principal principal);

    class UpdatePreferencesRequest {
        @NotBlank(message = "emailMinSeverity is required")
        @Pattern(regexp = "(?i)LOW|MEDIUM|CRITICAL", message = "emailMinSeverity must be LOW, MEDIUM or CRITICAL")
        private String emailMinSeverity;

        public String getEmailMinSeverity() { return emailMinSeverity; }
        public void setEmailMinSeverity(String v) { this.emailMinSeverity = v; }
    }

    /** Only {@code read: true} exists: a notification cannot be made unread again. */
    class MarkReadRequest {
        @NotNull(message = "read is required")
        private Boolean read;

        public Boolean getRead() { return read; }
        public void setRead(Boolean read) { this.read = read; }
    }
}
