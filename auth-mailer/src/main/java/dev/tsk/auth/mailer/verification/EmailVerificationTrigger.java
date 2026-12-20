package dev.tsk.auth.mailer.verification;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.function.Supplier;

/**
 * Wraps the application's {@link PostRegistrationHook} so that every new local registration also gets a
 * verification email, without replacing the hook.
 *
 * Why a wrapper and not a hook bean of our own: the default hook is what grants the new user their default role,
 * and it is registered {@code @ConditionalOnMissingBean}. A second hook bean from this module would silently switch
 * that off. So the original hook runs first, untouched (an exception from it still rolls the registration back, as
 * documented on the port), and only then is the email queued.
 *
 * The email is sent <b>after the registration transaction commits</b> and in the background, and nothing here can
 * fail the registration: the hook runs inside the registration transaction, so any exception thrown here would
 * roll the new user back.
 */
public class EmailVerificationTrigger implements PostRegistrationHook {

    private static final Logger log = LoggerFactory.getLogger(EmailVerificationTrigger.class);

    private final PostRegistrationHook delegate;
    private final Supplier<EmailVerificationService> service;
    private final Supplier<EmailAsyncExecutor> executor;

    public EmailVerificationTrigger(PostRegistrationHook delegate, Supplier<EmailVerificationService> service,
                                    Supplier<EmailAsyncExecutor> executor) {
        this.delegate = delegate;
        this.service = service;
        this.executor = executor;
    }

    @Override
    public void onRegistered(BaseUser user) {
        delegate.onRegistered(user);   // unchanged behaviour, including its rollback semantics
        try {
            String userId = user.getId();
            // On the request thread, so the challenge cookie lands on the registration response.
            String handle = service.get().newChallengeHandle();
            if (TransactionSynchronizationManager.isSynchronizationActive()) {
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        queue(userId, handle);
                    }
                });
            } else {
                queue(userId, handle);
            }
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/mailer] Could not schedule the verification email: {}", e.getClass().getSimpleName());
        }
    }

    private void queue(String userId, String handle) {
        try {
            executor.get().submit("registration verification email", () -> service.get().issueForUser(userId, null, handle));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/mailer] Could not queue the verification email: {}", e.getClass().getSimpleName());
        }
    }
}
