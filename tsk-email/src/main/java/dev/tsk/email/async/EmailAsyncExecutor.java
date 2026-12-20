package dev.tsk.email.async;

import dev.tsk.email.sender.EmailDeliveryException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A small bounded background queue: a slow or unreachable mail server must never add latency to a
 * request, and a flood must never grow memory without limit. When the queue is full the task is
 * <b>dropped</b> (reported through the return value and a WARN log); it never blocks the caller and
 * never runs on the caller's thread.
 *
 * Deliberately not a {@code java.util.concurrent.Executor} bean, so an unrelated {@code Executor}
 * injection point elsewhere in the application cannot pick it up.
 */
public class EmailAsyncExecutor implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(EmailAsyncExecutor.class);

    private final ThreadPoolExecutor pool;

    public EmailAsyncExecutor() {
        this(2, 100);
    }

    public EmailAsyncExecutor(int threads, int queueCapacity) {
        if (threads < 1 || queueCapacity < 1) throw new IllegalArgumentException("threads and queueCapacity must be at least 1");
        AtomicInteger n = new AtomicInteger();
        this.pool = new ThreadPoolExecutor(
                threads, threads, 60L, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(queueCapacity),
                r -> {
                    Thread t = new Thread(r, "tsk-email-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                },
                (r, p) -> { throw new RejectedExecutionException("email queue full"); });
        this.pool.allowCoreThreadTimeOut(true);
    }

    /** @return true if queued; false if the queue was full and the task was dropped. */
    public boolean submit(String description, Runnable task) {
        try {
            pool.execute(() -> {
                try {
                    task.run();
                } catch (Throwable t) {
                    // Our own exceptions are safe by contract; for anything else log the class only.
                    log.warn("[tsk-email] Background task '{}' failed: {}", description,
                            t instanceof EmailDeliveryException ? t.getMessage() : t.getClass().getSimpleName());
                }
            });
            return true;
        } catch (RejectedExecutionException e) {
            log.warn("[tsk-email] Email queue is full: dropping '{}'.", description);
            return false;
        }
    }

    @Override
    public void close() {
        pool.shutdown();
    }
}
