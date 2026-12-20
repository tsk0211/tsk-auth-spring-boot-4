package dev.tsk.payments.web;

import dev.tsk.payments.port.PaymentAccess;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.security.Principal;
import java.util.List;
import java.util.Set;

/**
 * Default {@link PaymentAccess} with Spring Security: the buyer is the signed-in user's name (with tsk-auth, the user id
 * from the token); admins hold one of {@code tsk.payments.admin.authorities}. Empty authorities means nobody is admin.
 */
public class TskPaymentAccess implements PaymentAccess {

    private final Set<String> adminAuthorities;

    public TskPaymentAccess(List<String> adminAuthorities) {
        this.adminAuthorities = adminAuthorities == null ? Set.of() : Set.copyOf(adminAuthorities);
    }

    @Override
    public String buyerId(Principal principal) {
        if (!(principal instanceof Authentication a) || !a.isAuthenticated()) return null;
        String name = a.getName();
        return name == null || name.isBlank() || "anonymousUser".equals(name) ? null : name;
    }

    @Override
    public boolean canAdminister(Principal principal) {
        if (adminAuthorities.isEmpty() || buyerId(principal) == null) return false;
        return ((Authentication) principal).getAuthorities().stream().map(GrantedAuthority::getAuthority).anyMatch(adminAuthorities::contains);
    }
}
