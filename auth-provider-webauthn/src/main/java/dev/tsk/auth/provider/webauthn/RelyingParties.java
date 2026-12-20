package dev.tsk.auth.provider.webauthn;

import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import dev.tsk.auth.core.port.FactorStore;

import java.time.Clock;

/** The one way this module builds its relying party, so the second factor and passkey sign-in agree on it. */
final class RelyingParties {

    private RelyingParties() { }

    static RelyingParty of(FactorStore factors, WebAuthnProperties props, Clock clock) {
        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder().id(props.getRpId()).name(props.getRpName()).build())
                .credentialRepository(new FactorCredentialRepository(factors))
                .origins(props.getOrigins())
                .clock(clock)
                .build();
    }
}
