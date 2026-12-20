package dev.tsk.auth.mailer.verification;

import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.mailer.EmailVerificationProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Creates the challenge handle for a code and hands it to the browser that asked, in an HttpOnly cookie. Must be called on
 * the request thread (the response is not reachable from the background thread that sends the email).
 *
 * When there is no web response to put the cookie on (a non-web caller, or the handle is switched off) the handle is empty,
 * and a code issued without a handle verifies without one: nothing is bound that the user could not satisfy.
 */
final class ChallengeHandles {

    private static final Logger log = LoggerFactory.getLogger(ChallengeHandles.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    private ChallengeHandles() {}

    static String issue(EmailVerificationProperties props) {
        if (!props.sendsCode() || !props.getCode().isChallengeHandle()) return "";
        try {
            return Web.setCookie(newHandle(), props);
        } catch (Throwable t) {   // servlet or spring-web classes absent: not a web app
            log.debug("[tsk-auth/mailer] No response to bind the code to: {}", t.getClass().getSimpleName());
            return "";
        }
    }

    private static String newHandle() {
        byte[] b = new byte[24];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Separate class so the servlet types are only loaded when a web response exists. */
    private static final class Web {
        static String setCookie(String handle, EmailVerificationProperties props) {
            var attributes = org.springframework.web.context.request.RequestContextHolder.getRequestAttributes();
            if (!(attributes instanceof org.springframework.web.context.request.ServletRequestAttributes servlet)
                    || servlet.getResponse() == null) {
                return "";
            }
            var request = servlet.getRequest();
            var cookie = org.springframework.http.ResponseCookie.from(EmailVerificationPort.CHALLENGE_COOKIE, handle)
                    .httpOnly(true)
                    .secure(request.isSecure() || "None".equalsIgnoreCase(props.getCode().getHandleSameSite()))
                    .sameSite(props.getCode().getHandleSameSite())
                    .path(props.getCode().getHandleCookiePath() != null && !props.getCode().getHandleCookiePath().isBlank()
                            ? props.getCode().getHandleCookiePath() : "/v1/auth/verifications")
                    .maxAge(Math.max(60, props.getCodeExpiryMinutes() * 60))
                    .build();
            servlet.getResponse().addHeader(org.springframework.http.HttpHeaders.SET_COOKIE, cookie.toString());
            return handle;
        }
    }
}
