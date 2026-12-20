package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.BeforeAll;

import java.util.Map;

/** Starts the stack once and gives tests a few shared helpers. */
abstract class StackTest {

    @BeforeAll
    static void stackIsUp() {
        Stack.get();
    }

    /** The newest message of the given kind ("SMS" or "EMAIL") sent to the address or number, from the dev outbox. */
    static String latestOutboxText(String kind, String to) {
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            JsonNode all = Client.gateway().anonymous("GET", "/dev/outbox", null).json();
            for (JsonNode e : all) {
                if (kind.equals(e.get("kind").asText()) && to.equals(e.get("to").asText())) {
                    return e.get("text").asText();
                }
            }
            try {
                Thread.sleep(300);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
        throw new AssertionError("No " + kind + " to " + to + " in the dev outbox");
    }

    /** The last whitespace-separated word of a message such as "TSK Auth code: 073295". */
    static String lastWord(String text) {
        String[] words = text.trim().split("\\s+");
        return words[words.length - 1];
    }

    static Map<String, Object> map(Object... keyValues) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            m.put((String) keyValues[i], keyValues[i + 1]);
        }
        return m;
    }
}
