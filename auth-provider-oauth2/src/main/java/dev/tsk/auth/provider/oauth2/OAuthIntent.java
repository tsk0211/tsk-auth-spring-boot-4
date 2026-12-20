package dev.tsk.auth.provider.oauth2;

import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.util.Locale;

/**
 * What the person meant to do when they started a provider sign-in: <b>log in</b> to an account they have, or
 * <b>sign up</b> for one they don't. A site has separate buttons for the two, and each button sends the intent:
 * {@code /oauth2/authorization/google?intent=signup}.
 *
 * <ul>
 *   <li>{@link #LOGIN}: never creates an account. If there is none, the person is sent to the sign-up page.</li>
 *   <li>{@link #SIGNUP}: never signs into an existing account. If there is one, the person is sent to the login page.</li>
 * </ul>
 *
 * Without an {@code intent} parameter the intent is {@link #LOGIN}: the safe reading, because a stray link can then
 * never create an account.
 */
public enum OAuthIntent {
    LOGIN, SIGNUP;

    /** The query parameter that carries the intent to {@code /oauth2/authorization/{provider}}. */
    public static final String PARAMETER = "intent";

    /** Key under which the intent is kept in the authorization request, so it survives the trip to the provider and back. */
    public static final String ATTRIBUTE = "tsk.intent";

    /** Where the callback leaves the intent for the user services (set when the saved authorization request is removed). */
    public static final String REQUEST_ATTRIBUTE = "tsk.auth.oauth2.intent";

    /** Unknown, blank or missing means {@link #LOGIN}. */
    public static OAuthIntent parse(String value) {
        if (value == null) return LOGIN;
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "signup", "sign-up", "sign_up", "register" -> SIGNUP;
            default -> LOGIN;
        };
    }

    /** The intent of the callback being handled right now, or {@link #LOGIN} when none can be found. */
    public static OAuthIntent current() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes == null) return LOGIN;
        Object value = attributes.getAttribute(REQUEST_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
        return value instanceof OAuthIntent intent ? intent : LOGIN;
    }
}
