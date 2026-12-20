package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;

/**
 * Reading the audit trail: who did what, to which thing, when, from where, and from what to what.
 * <pre>
 *   GET /admin/audit                          search, newest first (needs system:audit)
 *   GET /admin/audit/users/{userId}           everything one person did, or had done to them (needs system:audit)
 *   GET /admin/audit/export                   the same search as a CSV or NDJSON download (needs system:audit-export)
 *   GET /admin/audit/access?userId=&amp;at=      what a person could do at a moment in the past (needs system:audit)
 * </pre>
 * Filters (all optional): {@code type} (an event type, or {@code ACTION} for application actions), {@code action},
 * {@code actor} (who did it), {@code userId} (the account it is about), {@code subjectType}, {@code subjectId}, {@code scope},
 * {@code outcome} ({@code SUCCESS}, {@code DENIED}, {@code FAILED}), {@code from} (inclusive) and {@code to} (exclusive),
 * as ISO-8601 instants. Replace the behaviour by registering your own bean that implements this interface.
 */
@RequestMapping("/admin/audit")
public interface AuditApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> list(@RequestParam(name = "type", required = false) String type,
                           @RequestParam(name = "userId", required = false) String userId,
                           @RequestParam(name = "actor", required = false) String actor,
                           @RequestParam(name = "action", required = false) String action,
                           @RequestParam(name = "subjectType", required = false) String subjectType,
                           @RequestParam(name = "subjectId", required = false) String subjectId,
                           @RequestParam(name = "scope", required = false) String scope,
                           @RequestParam(name = "outcome", required = false) String outcome,
                           @RequestParam(name = "from", required = false) String from,
                           @RequestParam(name = "to", required = false) String to,
                           @RequestParam(name = "page", defaultValue = "0") int page,
                           @RequestParam(name = "size", defaultValue = "50") int size,
                           Principal principal);

    /** {@code as} is {@code actor} (what they did), {@code subject} (what was done to them) or {@code any} (both, the default). */
    @GetMapping("/users/{userId}")
    ResponseEntity<?> forUser(@PathVariable("userId") String userId,
                              @RequestParam(name = "as", defaultValue = "any") String as,
                              @RequestParam(name = "from", required = false) String from,
                              @RequestParam(name = "to", required = false) String to,
                              @RequestParam(name = "page", defaultValue = "0") int page,
                              @RequestParam(name = "size", defaultValue = "50") int size,
                              Principal principal);

    /** {@code format} is {@code csv} (the default) or {@code ndjson}. Streams newest first and stops at the configured maximum of rows. */
    @GetMapping("/export")
    ResponseEntity<?> export(@RequestParam(name = "format", defaultValue = "csv") String format,
                             @RequestParam(name = "type", required = false) String type,
                             @RequestParam(name = "userId", required = false) String userId,
                             @RequestParam(name = "actor", required = false) String actor,
                             @RequestParam(name = "involving", required = false) String involving,
                             @RequestParam(name = "action", required = false) String action,
                             @RequestParam(name = "subjectType", required = false) String subjectType,
                             @RequestParam(name = "subjectId", required = false) String subjectId,
                             @RequestParam(name = "scope", required = false) String scope,
                             @RequestParam(name = "outcome", required = false) String outcome,
                             @RequestParam(name = "from", required = false) String from,
                             @RequestParam(name = "to", required = false) String to,
                             Principal principal, jakarta.servlet.http.HttpServletResponse response);

    /** What the person could do at {@code at}, worked out from the recorded grants and revocations of roles. */
    @GetMapping("/access")
    ResponseEntity<?> accessAt(@RequestParam(name = "userId") String userId,
                               @RequestParam(name = "at") String at,
                               Principal principal);
}
