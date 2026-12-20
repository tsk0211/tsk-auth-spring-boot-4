package dev.tsk.auth.mailer.invitation;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

/**
 * Inviting a person to an account that was created for them.
 *
 * <pre>
 *   POST /admin/invitations           {email, name?}                 create the account and the link (needs identity:user-create)
 *   POST /invitations/confirmations   {token, code, password}        public: accept it
 * </pre>
 *
 * Accepting is public: the person has no account to sign in to yet. Everything that can go wrong with the token or
 * code answers the same 400, so nothing can be probed. Replace the behaviour by registering a bean that implements
 * this interface.
 */
public interface InvitationApi extends TskAuthApi {

    @PostMapping("/admin/invitations")
    ResponseEntity<?> invite(@RequestBody(required = false) InviteRequest req, Authentication auth);

    @PostMapping("/invitations/confirmations")
    ResponseEntity<?> accept(@RequestBody(required = false) AcceptRequest req, HttpServletRequest http);

    record InviteRequest(String email, String name) {}

    record AcceptRequest(String token, String code, String password) {}
}
