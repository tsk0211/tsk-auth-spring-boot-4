package dev.tsk.auth.provider.webauthn;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.exception.Base64UrlException;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Lets the Yubico library see the user's WebAuthn factors as its "registered credentials". The WebAuthn
 * username is our user id, and the user handle is that id's bytes, so nothing about the person is shared
 * with the authenticator beyond what the browser is told at registration.
 *
 * Only ACTIVE factors count: a pending one has not proved possession yet.
 */
class FactorCredentialRepository implements CredentialRepository {

    private final FactorStore factors;

    FactorCredentialRepository(FactorStore factors) {
        this.factors = factors;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        Set<PublicKeyCredentialDescriptor> ids = new LinkedHashSet<>();
        for (Factor f : activeKeys(username)) {
            id(f).ifPresent(id -> ids.add(PublicKeyCredentialDescriptor.builder().id(id).build()));
        }
        return ids;
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return Optional.of(handle(username));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return Optional.of(new String(userHandle.getBytes(), StandardCharsets.UTF_8));
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        String userId = new String(userHandle.getBytes(), StandardCharsets.UTF_8);
        for (Factor f : activeKeys(userId)) {
            if (id(f).filter(credentialId::equals).isEmpty()) continue;
            try {
                return Optional.of(RegisteredCredential.builder()
                        .credentialId(credentialId)
                        .userHandle(userHandle)
                        .publicKeyCose(ByteArray.fromBase64Url(f.data(WebAuthnMfaProvider.PUBLIC_KEY)))
                        .signatureCount(f.getCounter() != null ? f.getCounter() : 0L)
                        .build());
            } catch (Base64UrlException | RuntimeException e) {
                return Optional.empty();   // a corrupt record is no credential
            }
        }
        return Optional.empty();
    }

    /**
     * Credential ids are not looked up across users: the store has no such query. The library uses this
     * only to refuse registering a credential id that already exists; authenticators generate unique ids.
     */
    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return Set.of();
    }

    static ByteArray handle(String userId) {
        return new ByteArray(userId.getBytes(StandardCharsets.UTF_8));
    }

    private List<Factor> activeKeys(String userId) {
        return factors.findActiveByUserId(userId).stream()
                .filter(f -> WebAuthnMfaProvider.TYPE.equalsIgnoreCase(f.getType()))
                .filter(f -> f.data(WebAuthnMfaProvider.CREDENTIAL_ID) != null && f.data(WebAuthnMfaProvider.PUBLIC_KEY) != null)
                .toList();
    }

    static Optional<ByteArray> id(Factor f) {
        try {
            return Optional.of(ByteArray.fromBase64Url(f.data(WebAuthnMfaProvider.CREDENTIAL_ID)));
        } catch (Base64UrlException | RuntimeException e) {
            return Optional.empty();
        }
    }
}
