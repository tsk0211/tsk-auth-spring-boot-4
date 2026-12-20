package dev.tsk.auth.core.notify;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EventSeverityPolicyTest {

    @Test
    void shippedRatingsForTheKeyEvents() {
        EventSeverityPolicy p = new EventSeverityPolicy();
        assertEquals(EventSeverity.ZERO, p.severityOf(EventType.LOGIN_SUCCESS));
        assertEquals(EventSeverity.ZERO, p.severityOf(EventType.API_KEY_USED));
        assertEquals(EventSeverity.MEDIUM, p.severityOf(EventType.USER_CREATED));   // moved up on purpose: it carries the opt-out instructions
        assertEquals(EventSeverity.LOW, p.severityOf(EventType.SUBSCRIPTION_LIMIT_REACHED));
        assertEquals(EventSeverity.MEDIUM, p.severityOf(EventType.PIN_CHANGED));
        assertEquals(EventSeverity.MEDIUM, p.severityOf(EventType.MFA_ENROLLED));
        assertEquals(EventSeverity.CRITICAL, p.severityOf(EventType.PASSWORD_CHANGED));
        assertEquals(EventSeverity.CRITICAL, p.severityOf(EventType.MFA_REMOVED));
        assertEquals(EventSeverity.CRITICAL, p.severityOf(EventType.REFRESH_TOKEN_REUSE_DETECTED));
    }

    @Test
    void emailChangeAndTemplateEditingAreRatedOnPurpose() {
        EventSeverityPolicy p = new EventSeverityPolicy();
        assertEquals(EventSeverity.CRITICAL, p.severityOf(EventType.EMAIL_CHANGED));          // account-takeover territory: always emailed
        assertEquals(EventSeverity.MEDIUM, p.severityOf(EventType.EMAIL_TEMPLATE_PUBLISHED)); // changes what every user is mailed
        assertEquals(EventSeverity.LOW, p.severityOf(EventType.EMAIL_TEMPLATE_UPDATED));      // a draft is not live
    }

    @Test
    void anUnratedEventIsSilent() {
        EventSeverityPolicy p = new EventSeverityPolicy();
        assertEquals(EventSeverity.ZERO, p.severityOf(EventType.PERMISSION_DENIED));   // deprecated, never published
        assertEquals(EventSeverity.ZERO, p.severityOf(null));
    }

    @Test
    void overridesReplaceTheDefaultForThatEventOnly() {
        EventSeverityPolicy p = new EventSeverityPolicy(Map.of(EventType.PIN_CHANGED, EventSeverity.LOW));
        assertEquals(EventSeverity.LOW, p.severityOf(EventType.PIN_CHANGED));
        assertEquals(EventSeverity.MEDIUM, p.severityOf(EventType.PIN_SET));
    }

    @Test
    void everyEventThatMattersIsRatedOnPurpose() {
        // Guard: the events this change starts publishing must each have a deliberate, non-silent rating.
        for (EventType t : new EventType[]{EventType.PASSWORD_CHANGED, EventType.PASSWORD_SET, EventType.PIN_SET,
                EventType.PIN_CHANGED, EventType.PROFILE_CHANGED, EventType.MFA_ENROLLED, EventType.MFA_REMOVED,
                EventType.BACKUP_CODES_REGENERATED, EventType.SESSION_REVOKED, EventType.OTHER_SESSIONS_REVOKED,
                EventType.USER_CREATED, EventType.PASSWORD_RESET_REQUESTED, EventType.POLICY_PUBLISHED,
                EventType.POLICY_DISABLED, EventType.API_KEY_CREATED, EventType.API_KEY_REVOKED,
                EventType.API_KEY_RATE_ANOMALY, EventType.OAUTH_CLIENT_CREATED, EventType.OAUTH_CLIENT_DEACTIVATED}) {
            assertTrue(new EventSeverityPolicy().severityOf(t).atLeast(EventSeverity.LOW), t + " must not be silent");
        }
    }

    @Test
    void ordering() {
        assertTrue(EventSeverity.CRITICAL.atLeast(EventSeverity.MEDIUM));
        assertTrue(EventSeverity.MEDIUM.atLeast(EventSeverity.MEDIUM));
        assertTrue(!EventSeverity.LOW.atLeast(EventSeverity.MEDIUM));
        assertTrue(!EventSeverity.ZERO.isSelectableThreshold());
    }
}
