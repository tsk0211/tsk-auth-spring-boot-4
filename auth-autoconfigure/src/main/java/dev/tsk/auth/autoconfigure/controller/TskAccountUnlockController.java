package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.lock.AccountUnlock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** The default {@link AccountUnlockApi}: answers at once and leaves the lookup and the mail to {@link AccountUnlock}. */
@RestController
public class TskAccountUnlockController implements AccountUnlockApi {

    private static final Logger log = LoggerFactory.getLogger(TskAccountUnlockController.class);

    static final String SENT = "If that account is locked, we have emailed a code to unlock it.";
    static final String UNLOCKED = "Your account is unlocked. You can sign in now.";
    static final String BAD_CODE = "That code is wrong or has expired. Ask for a new one.";

    private final AccountUnlock unlock;
    /**
     * Where a code request runs. Sending runs only for a locked account, so doing it before answering would make that
     * reply slower than the one for any other address. The default runs on the calling thread (what unit tests want).
     */
    private Executor executor = Runnable::run;

    public TskAccountUnlockController(AccountUnlock unlock) {
        this.unlock = Objects.requireNonNull(unlock, "unlock");
    }

    public void setExecutor(Executor executor) {
        this.executor = executor != null ? executor : Runnable::run;
    }

    /** A small bounded pool for code requests: when it is full a request is dropped (and logged), never blocked. */
    public static ExecutorService backgroundExecutor() {
        return new ThreadPoolExecutor(1, 2, 60, TimeUnit.SECONDS, new ArrayBlockingQueue<>(200),
                runnable -> {
                    Thread t = new Thread(runnable, "tsk-auth-unlock-mail");
                    t.setDaemon(true);
                    return t;
                },
                (runnable, pool) -> log.warn("[tsk-auth] Unlock-code queue is full; a request was dropped. The user can ask again."));
    }

    @Override
    public ResponseEntity<?> start(StartUnlockRequest req) {
        String email = req.email();
        executor.execute(() -> unlock.sendCode(email));
        return ResponseEntity.accepted().body(Map.of("success", true, "message", SENT));
    }

    @Override
    public ResponseEntity<?> confirm(ConfirmUnlockRequest req) {
        if (unlock.confirm(req.email(), req.code().trim())) {
            return ResponseEntity.ok(Map.of("success", true, "message", UNLOCKED));
        }
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("success", false, "message", BAD_CODE));
    }
}
