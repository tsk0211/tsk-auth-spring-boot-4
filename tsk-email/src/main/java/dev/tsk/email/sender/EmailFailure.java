package dev.tsk.email.sender;

/** What a failure callback learns: safe to log or store. No link, code, body or unmasked address. */
public record EmailFailure(String provider, String reason, String subject, String maskedRecipient) {}
