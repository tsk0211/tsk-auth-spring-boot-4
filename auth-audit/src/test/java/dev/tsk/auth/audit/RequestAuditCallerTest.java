package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.spring.security.SessionDetails;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Where the audit entry's "who" and "from where" come from. */
class RequestAuditCallerTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        RequestContextHolder.resetRequestAttributes();
    }

    private static MockHttpServletRequest request() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("203.0.113.9");
        request.addHeader("User-Agent", "Chrome/130");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        return request;
    }

    @Test
    void aSignedInUserIsTheActorWithTheirSessionAddressAndDevice() {
        MockHttpServletRequest request = request();
        UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken("U1", null, List.of());
        auth.setDetails((SessionDetails) () -> "S1");
        SecurityContextHolder.getContext().setAuthentication(auth);

        AuditCaller caller = new RequestAuditCaller((remote, headers) -> remote).current();

        assertThat(caller.actorId()).isEqualTo("U1");
        assertThat(caller.actorType()).isEqualTo("USER");
        assertThat(caller.sessionId()).isEqualTo("S1");
        assertThat(caller.ipAddress()).isEqualTo("203.0.113.9");
        assertThat(caller.userAgent()).isEqualTo("Chrome/130");
        assertThat(caller.requestId()).isNotBlank();
    }

    @Test
    void anApiKeyIsRecordedAsSuchSoItsCallsAreNotMistakenForThePerson() {
        request();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("U1", null, List.of(new SimpleGrantedAuthority("SCOPE_data:read"))));

        assertThat(new RequestAuditCaller(null).current().actorType()).isEqualTo("API_KEY");
    }

    @Test
    void anAnonymousCallerHasNoActor() {
        request();
        SecurityContextHolder.getContext().setAuthentication(
                new AnonymousAuthenticationToken("k", "anonymousUser", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))));

        AuditCaller caller = new RequestAuditCaller(null).current();

        assertThat(caller.actorId()).isNull();
        assertThat(caller.ipAddress()).isEqualTo("203.0.113.9");
    }

    @Test
    void theClientAddressComesFromTheConfiguredResolverBehindAProxy() {
        MockHttpServletRequest request = request();
        request.addHeader("X-Forwarded-For", "198.51.100.77");

        AuditCaller caller = new RequestAuditCaller((remote, headers) -> headers.apply("X-Forwarded-For").get(0)).current();

        assertThat(caller.ipAddress()).isEqualTo("198.51.100.77");
    }

    @Test
    void aWellFormedIncomingRequestIdIsKeptAndEveryCallInOneRequestSeesTheSameOne() {
        MockHttpServletRequest request = request();
        request.addHeader("X-Request-Id", "abc-12345678");
        RequestAuditCaller callers = new RequestAuditCaller(null);

        assertThat(callers.current().requestId()).isEqualTo("abc-12345678");
        assertThat(callers.current().requestId()).isEqualTo("abc-12345678");
    }

    @Test
    void anUnsafeIncomingRequestIdIsReplaced_andItStaysTheSameWithinTheRequest() {
        MockHttpServletRequest request = request();
        request.addHeader("X-Request-Id", "bad\nid with spaces");
        RequestAuditCaller callers = new RequestAuditCaller(null);

        String first = callers.current().requestId();

        assertThat(first).doesNotContain("\n").doesNotContain(" ");
        assertThat(callers.current().requestId()).isEqualTo(first);
    }

    @Test
    void outsideARequestThereIsNothingToSayAboutTheCallerButNothingBreaks() {
        AuditCaller caller = new RequestAuditCaller(null).current();

        assertThat(caller.actorId()).isNull();
        assertThat(caller.ipAddress()).isNull();
        assertThat(caller.requestId()).isNull();
    }
}
