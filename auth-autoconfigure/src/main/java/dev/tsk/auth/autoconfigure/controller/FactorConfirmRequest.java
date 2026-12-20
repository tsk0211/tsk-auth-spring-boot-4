package dev.tsk.auth.autoconfigure.controller;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Proof that the user holds the factor being enrolled. */
public class FactorConfirmRequest {

    /** The code from the app / email / phone, or a WebAuthn attestation as JSON. */
    @NotBlank(message = "proof is required")
    @Size(max = 16000, message = "proof must be at most 16000 characters")
    private String proof;

    public String getProof() { return proof; }
    public void setProof(String proof) { this.proof = proof; }
}
