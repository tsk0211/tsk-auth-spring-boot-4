package dev.tsk.sample.agent;

import dev.tsk.auth.spring.authorize.Authorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** Small endpoints that show the other access levels: public, "any signed-in user", and global-admin only. */
@RestController
@RequestMapping("/api")
public class PlatformController {

    private final AgentRepository agents;

    public PlatformController(AgentRepository agents) {
        this.agents = agents;
    }

    /** Public: the security configuration lets this path through without a token. */
    @GetMapping("/public/ping")
    public Map<String, String> ping() {
        return Map.of("status", "ok", "service", "agent-service");
    }

    /**
     * Shows what this service received from the gateway. The gateway validated the token and added the identity
     * headers; it also removed any {@code X-User-Id} the client tried to send, so this id cannot be forged.
     */
    @GetMapping("/whoami")
    public Map<String, Object> whoami(Authentication auth) {
        List<String> roles = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a.startsWith("ROLE_"))
                .map(a -> a.substring("ROLE_".length()))
                .toList();
        return Map.of("userId", auth.getName(), "roles", roles, "via", "gateway headers");
    }

    /** A global permission with no resource: only people whose roles hold {@code system:config} (owner, admin). */
    @GetMapping("/admin/summary")
    @Authorize("system:config")
    public Map<String, Object> summary() {
        return Map.of("agents", agents.count());
    }
}
