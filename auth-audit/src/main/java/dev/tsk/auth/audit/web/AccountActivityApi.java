package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;

/**
 * A person's own recent activity: their sign-ins, password and factor changes, new devices, and what administrators did to their
 * account. The id in the path is the caller's own (any other is a 403), like the rest of {@code /accounts/{id}}.
 * <pre>
 *   GET /accounts/{id}/activity?from=&amp;to=&amp;page=&amp;size=     newest first
 * </pre>
 * Shows what the person did themselves with the address and device it came from, and what others did to the account without
 * naming them. Replace the behaviour by registering your own bean that implements this interface.
 */
@RequestMapping("/accounts/{id}/activity")
public interface AccountActivityApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> activity(@PathVariable("id") String id,
                               @RequestParam(name = "from", required = false) String from,
                               @RequestParam(name = "to", required = false) String to,
                               @RequestParam(name = "page", defaultValue = "0") int page,
                               @RequestParam(name = "size", defaultValue = "20") int size,
                               Principal principal);
}
