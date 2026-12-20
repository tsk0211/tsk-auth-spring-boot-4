package dev.tsk.auth.mailer.invitation;

import dev.tsk.auth.mailer.invitation.InvitationService.AcceptOutcome;
import dev.tsk.auth.spring.authorize.Authorize;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Default {@link InvitationApi}. {@code POST /admin/invitations} creates an account for a person (needs
 * {@code identity:user-create}; the path is also under {@code /admin/**}, which the chain limits to
 * {@code identity:user-read}) and returns the invitation link once. {@code POST /invitations/confirmations} is public:
 * the person sends the link token, the code from their email and a new password. Everything that can go wrong with
 * the token or code answers the same 400, so nothing can be probed.
 */
@RestController
public class TskInvitationController implements InvitationApi {

    private final InvitationService service;

    public TskInvitationController(InvitationService service) {
        this.service = service;
    }

    @Override
    @Authorize("identity:user-create")
    public ResponseEntity<?> invite(InviteRequest req, Authentication auth) {
        if (req == null || req.email() == null) return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
        try {
            InvitationService.Created c = service.invite(req.email(), req.name(), auth == null ? null : auth.getName());
            return ResponseEntity.status(201).body(Map.of(
                    "userId", c.userId(), "email", c.email(), "invitationLink", c.link(),
                    "expiresAt", c.expiresAt().toString(), "codeEmailed", c.codeEmailed(),
                    "message", "Give the person this link. The code needed with it was emailed to them."));
        } catch (InvitationService.InviteException e) {
            return switch (e.problem()) {
                case INVALID_EMAIL -> ResponseEntity.badRequest().body(Map.of("error", "invalid_email"));
                case EMAIL_TAKEN -> ResponseEntity.status(409).body(Map.of("error", "email_unavailable"));
            };
        }
    }

    @Override
    public ResponseEntity<?> accept(AcceptRequest req, HttpServletRequest http) {
        if (req == null || req.token() == null || req.token().length() > 256 || (req.code() != null && req.code().length() > 24)) {
            return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
        }
        AcceptOutcome outcome = service.accept(req.token(), req.code(), req.password(), http.getRemoteAddr());
        return switch (outcome) {
            case ACCEPTED -> ResponseEntity.ok(Map.of("accepted", true, "message", "Your account is ready. Sign in with your email and new password."));
            case EXPIRED -> ResponseEntity.status(410).body(Map.of("error", "invitation_expired"));
            case WEAK_PASSWORD -> ResponseEntity.badRequest().body(Map.of("error", "weak_password",
                    "message", "Choose a stronger password: it does not meet the password rules."));
            case INVALID -> ResponseEntity.badRequest().body(Map.of("error", "invalid_invitation"));
        };
    }
}
