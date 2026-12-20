package dev.tsk.sample.dev;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * SAMPLE ONLY. Lists the SMS codes and emails the application sent, newest first.
 *
 * <p>No security chain covers {@code /dev/**} (the library's chain only covers its own paths), so this is open. That
 * is acceptable for a throwaway demo and a serious hole anywhere else.
 */
@RestController
@RequestMapping("/dev/outbox")
@ConditionalOnProperty(name = "sample.dev-outbox.enabled", havingValue = "true")
public class DevOutboxController {

    private final DevOutbox outbox;

    public DevOutboxController(DevOutbox outbox) {
        this.outbox = outbox;
    }

    @GetMapping
    public List<DevOutbox.Entry> list() {
        return outbox.list();
    }

    @DeleteMapping
    public ResponseEntity<Void> clear() {
        outbox.clear();
        return ResponseEntity.noContent().build();
    }
}
