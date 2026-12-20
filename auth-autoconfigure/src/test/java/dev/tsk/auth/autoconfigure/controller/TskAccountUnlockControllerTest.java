package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.lock.AccountUnlock;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.Map;
import java.util.concurrent.ExecutorService;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TskAccountUnlockControllerTest {

    private final AccountUnlock unlock = mock(AccountUnlock.class);
    private final TskAccountUnlockController controller = new TskAccountUnlockController(unlock);

    @Test
    void askingForACodeAlwaysAnswersTheSame() {
        ResponseEntity<?> reply = controller.start(new AccountUnlockApi.StartUnlockRequest("alice@x.com"));

        assertThat(reply.getStatusCode().value()).isEqualTo(202);
        assertThat(((Map<?, ?>) reply.getBody()).get("message")).isEqualTo(TskAccountUnlockController.SENT);
        verify(unlock).sendCode("alice@x.com");
    }

    @Test
    void theRightCodeUnlocksAndAWrongOneIsRefused() {
        when(unlock.confirm("alice@x.com", "123456")).thenReturn(true);

        ResponseEntity<?> ok = controller.confirm(new AccountUnlockApi.ConfirmUnlockRequest("alice@x.com", " 123456 "));
        ResponseEntity<?> bad = controller.confirm(new AccountUnlockApi.ConfirmUnlockRequest("alice@x.com", "654321"));

        assertThat(ok.getStatusCode().value()).isEqualTo(200);
        assertThat(((Map<?, ?>) ok.getBody()).get("message")).isEqualTo(TskAccountUnlockController.UNLOCKED);
        assertThat(bad.getStatusCode().value()).isEqualTo(400);
        assertThat(((Map<?, ?>) bad.getBody()).get("message")).isEqualTo(TskAccountUnlockController.BAD_CODE);
    }

    @Test
    void codeRequestsCanRunInTheBackground() throws Exception {
        ExecutorService pool = TskAccountUnlockController.backgroundExecutor();
        try {
            controller.setExecutor(pool);
            controller.start(new AccountUnlockApi.StartUnlockRequest("bob@x.com"));
            pool.shutdown();
            assertThat(pool.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            verify(unlock).sendCode("bob@x.com");
        } finally {
            pool.shutdownNow();
        }
        controller.setExecutor(null);
        controller.start(new AccountUnlockApi.StartUnlockRequest("carol@x.com"));
        verify(unlock).sendCode("carol@x.com");
    }
}
