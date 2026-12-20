package dev.tsk.payments.port;

import java.security.Principal;

/**
 * Who the signed-in caller is as a buyer, and whether they may use the payments admin endpoints. The buyer always comes
 * from the signed-in user, never from the request body.
 */
public interface PaymentAccess {

    /** {@code null} when the caller is not signed in. */
    String buyerId(Principal principal);

    boolean canAdminister(Principal principal);
}
