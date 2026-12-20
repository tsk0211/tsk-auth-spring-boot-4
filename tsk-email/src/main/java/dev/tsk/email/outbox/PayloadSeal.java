package dev.tsk.email.outbox;

/**
 * Protects a stored payload. {@link #NONE} stores it as it is; {@link AesGcmPayloadSeal} encrypts it so the store never
 * holds a readable code, link or address.
 */
public interface PayloadSeal {

    /** Stores payloads as they are. */
    PayloadSeal NONE = new PayloadSeal() {
        @Override public String seal(String entryId, String payload) { return payload; }
        @Override public String open(String entryId, String stored) { return stored; }
    };

    /** @return what the store keeps for the entry with this id */
    String seal(String entryId, String payload);

    /** @throws IllegalArgumentException when {@code stored} was not sealed for this entry or cannot be read */
    String open(String entryId, String stored);
}
