package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * {@code GET /authorization/resources?type=&search=}: the resources of a type the caller may administer, for an
 * admin screen's resource picker. Discovery is itself authorized: the default implementation requires
 * {@code identity:role-assign} and then narrows the results to resources the caller has some administrative standing
 * on, so a scoped admin cannot use it to enumerate resources outside their reach. Replace the behaviour by registering a
 * bean that implements this interface.
 */
@RequestMapping("/authorization/resources")
public interface ResourceDiscoveryApi extends TskAuthApi {

    @GetMapping
    ResponseEntity<?> resources(@RequestParam("type") String type,
                                @RequestParam(name = "search", required = false, defaultValue = "") String search,
                                Authentication auth);
}
