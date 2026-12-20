package dev.tsk.payments.api;

import dev.tsk.payments.model.Payable;

import java.util.Optional;

/**
 * Your application implements this to say what can be bought and for how much. The price always comes from here, on the
 * server; nothing the browser sends can change it. Register one bean per kind of item ({@code plan}, {@code credits},
 * {@code course}...) or one that handles several.
 */
public interface TskPayableResolver {

    /** Whether this resolver prices items of {@code itemType}. */
    boolean supports(String itemType);

    /**
     * The item, priced for {@code buyerId} in {@code currency} (the default currency when {@code null}). Empty when it is not
     * for sale to this buyer, or not in that currency.
     */
    Optional<Payable> resolve(String itemType, String itemId, String currency, String buyerId);
}
