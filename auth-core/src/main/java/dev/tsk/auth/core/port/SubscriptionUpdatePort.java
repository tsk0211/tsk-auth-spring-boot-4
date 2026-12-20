package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionRecord;

import java.util.Optional;

/**
 * The one way to change a user's subscription. tsk-payments calls it after a verified payment; an application that
 * bills some other way calls it itself, or registers its own bean. A change older than the last one applied is ignored.
 */
public interface SubscriptionUpdatePort {

    SubscriptionRecord apply(SubscriptionChange change);

    Optional<SubscriptionRecord> current(String userId);
}
