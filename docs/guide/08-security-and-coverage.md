# 8. Security and coverage

This page answers two questions honestly: **what does tsk-auth cover** compared with what an application that serves
the public normally needs, and **what must you still do yourself** before going live.

The yardsticks are the usual ones: the OWASP Application Security Verification Standard (authentication, session
management, access control, error handling), NIST SP 800-63B (passwords, second factors, sessions) and the OWASP Top
10. This is a practical comparison, not a certification.

## How much to trust this page

| Evidence | Meaning |
|---|---|
| **Run** | Observed against a running app and, for most rows, **repeated by the sample's automated black-box tests** ([chapter 9](09-sample-walkthrough.md)): sign-up, login, wrong password, lockout, refresh and the CSRF header, logout, sessions, custom user fields, TOTP with replay protection, backup codes, SMS, owner/other-user/anonymous access, sharing, roles created at runtime, the gateway and forged headers, email verification and recovery, error bodies. |
| **Read** | Confirmed by reading the code, but not exercised end to end. |
| **Not checked** | Not reviewed. Treat as unknown. |

The test suites of the core, Spring and autoconfigure modules pass (several hundred tests), and the sample's black-box
suite passes against real services and a real PostgreSQL. **No independent security review or penetration test has been
done.** WebAuthn with a real authenticator, social login callbacks, API keys, MongoDB and Docker Compose were not run
for this page.

## Scorecard

Ratings: **Good** (meets the usual expectation), **Adequate** (acceptable with the noted action), **Partial**
(real gaps), **Gap** (not provided), **Unknown** (not checked).

### Authentication

| Area | What a public app needs | tsk-auth | Rating | Evidence |
|---|---|---|---|---|
| Password storage | Slow salted hash | BCrypt. Password at most 72 bytes (a BCrypt limit), at least 8 characters. No breached-password check, no composition rules (NIST discourages those). | Good | Read |
| Brute force | Limit guesses | 5 failures lock that user from that IP for 15 minutes. **A second counter per account across all addresses** (default 10 failures an hour) then locks the account on every device and ends its sessions; an emailed code, a completed password reset or an admin unlocks it. All numbers are configurable. | Good | Run |
| Account enumeration | Same answer for known and unknown | Login start answers the same for unknown accounts; wrong factor is a plain 401. Recovery and verification always answer 202. **Sign-up answers 409 when an email exists, and the username-check endpoint tells whether a name is taken**, by design. | Adequate | Run / Read |
| Second factor | TOTP or stronger | TOTP with replay protection, single-use backup codes, SMS (through your sender), WebAuthn, email codes. Removing a factor needs a step-up code. SMS is the weakest option. | Good (TOTP, backup codes, SMS), Unknown (WebAuthn beyond the start of enrollment) | Run |
| Session design | Short access token, protected refresh | 5-minute RS256 access token, refresh token in an HttpOnly cookie, rotation on every refresh, reuse detection with a short server-side grace window for concurrent or retried refreshes, per-session revoke, concurrent limit (10). | Good | Run / Read |
| Logout | Real server-side end | Refresh token dies at once. **An access token already issued works until it expires** (5 min default). | Adequate | Run |
| Cookies and CSRF | HttpOnly, Secure, SameSite, CSRF defence | `_rf` HttpOnly; `Secure` and `SameSite=Strict` by default; the refresh call needs a matching `X-XSRF-TOKEN`. | Good | Run |
| Key management | Protect signing keys | Signing keys and cookie keys are encrypted in the database with one master secret. Keys rotate. **No documented procedure to rotate the master secret itself**; changing it breaks existing sessions. | Adequate | Run / Read |
| Account recovery | Single-use, short-lived, no oracle | Token in the request body, 15 minutes by default, same reply whether the account exists, single use, and success ends all sessions and voids earlier access tokens. | Good | Run |
| Email verification | Optional but available | Link (any browser, once) or code (the browser that signed up), resend cooldown, attempt limits; can be made mandatory. | Good | Run |
| Email validation | Reject malformed addresses | One `@`, a local part and a dotted domain without empty labels; a malformed address is a `400 "Invalid email address"` (`409` only means "already registered"). Older versions answered `409` and accepted `x@@example.com`. | Good | Run |
| Custom user data | Server-only fields stay server-only | `@Sensitive` fields are never returned or accepted; read-only fields cannot be set by a client; validation is all-or-nothing. | Good | Run |
| Social login | Correct OAuth2 / OIDC | Built on Spring Security's OAuth2 client. External accounts link by `(provider, providerId)`. **The identity-linking race handling and cookie handling in this flow have not been reviewed.** | Unknown | Not checked |
| Machine access | Scoped keys | API keys and client credentials, off by default, scoped. | Unknown | Not checked |
| Data erasure | Delete on request | Account delete is a **soft delete** (marked deleted, sessions revoked). No hard delete. | Gap | Read |

### Authorization

| Area | What a public app needs | tsk-auth | Rating | Evidence |
|---|---|---|---|---|
| Deny by default | No implicit allow | Yes. Any error denies. Explicit deny beats allow. | Good | Run |
| Endpoint permissions | Guard each endpoint | `@Authorize` before the method runs; roles and permissions are data. | Good | Run |
| Per-resource access | User A cannot touch user B's data | Works with a grant per resource (you create the grant on create). Verified: owner allowed, other user 403, anonymous 401. | Adequate | Run |
| Ownership and sharing | Owner, share with team or public | Owner and **user-to-user** sharing work when the application writes the grants (the sample does, with owner-only sharing and viewer or editor roles). **Not provided:** an owner field, automatic owner grants, "share with a group, team or workspace", public or link access. See [Authorization](05-authorization.md). | Partial | Run |
| Roles at runtime | Change access without a deploy | An administrator creates roles and grants or revokes them on a resource or globally through the admin API; takes effect on the next request. | Good | Run |
| Listing what a user may see | Filtered lists | Not provided; do it in your own query. | Gap | Read |
| Error responses | No information leak | 403 body has a stable code and a request id; the reason stays in the server log. | Good | Run |
| Conditions (ABAC) | Context rules | Restrict only; fail closed when attributes are missing (fixed in this release). Needs your `AttributeSource`. | Adequate | Read |
| Revocation speed | Immediate | Immediate without Redis; up to 30 s with the relationship cache. | Adequate | Read |
| Misuse resistance | Hard to leave unprotected | `@Authorize` on an interface method is enforced, and on a private, final or static method it stops startup; calls inside the same class are still not checked. | Partial | Read |

### Operations

| Area | tsk-auth | Rating | Evidence |
|---|---|---|---|
| Input validation | Request bodies are validated with length limits; custom fields are validated and all-or-nothing. | Good | Read |
| Error format | One consistent shape, no stack traces. | Good | Run |
| Audit trail | Auth events are published (Kafka if enabled). No built-in audit log or viewer. | Partial | Read |
| Transport security | HTTPS is your deployment's job. Cookies are `Secure` by default. | Your job | n/a |
| Security headers | Spring Security's defaults apply on both chains; nothing library-specific. | Adequate | Not checked |
| Dependency vulnerabilities | Not scanned for this page. | Unknown | Not checked |

## The audit trail

The audit trail is the module **`auth-audit`**. The starter includes it and it is **on by default**; to switch it off, set
`tsk.auth.audit.enabled=false` (nothing is recorded, nothing is written, the endpoints and the `AUDITOR` role do not exist,
and no writer thread is started), or leave the dependency out of your build. Its tables come with the module (migrations
V17 and V18 are in its jar), so an application without it has no audit tables. It depends on `auth-core` and `auth-spring`
only, so it can also be used on its own.

The trail answers one question for compliance: **who did what, to which thing, in which scope, when, from where, and from what
to what.** Everything is recorded once, never changed, and written off the request thread, so it costs the request microseconds.

### What an entry holds

| Field | Meaning |
|---|---|
| `occurredAt` | when it happened (the moment of the action, not of the write) |
| `actorId`, `actorType` | who did it: `USER`, `API_KEY` (a key's calls are never mistaken for the person) or `SYSTEM` |
| `type`, `action` | the library event (`USER_DELETED`) or `ACTION` for your own; `action` is a stable name (`user.deleted`, `workspace.rename`) |
| `userId` | the account the event is about (the target of an admin action); for what a person did to themselves, the same as the actor |
| `subjectType`, `subjectId` | the thing acted on: `user`, `workspace`, `project` ... |
| `scopeId` | the workspace or project it happened in, so "everything in this project" is one filter |
| `outcome` | `SUCCESS`, `DENIED` (refused for lack of permission) or `FAILED` |
| `changes` | the fields that changed, each `{field, from, to}` (`status: ACTIVE -> SUSPENDED`, `name: Old -> New`) |
| `ipAddress`, `deviceInfo`, `requestId`, `sessionId` | where it came from and which request and sign-in it was part of |
| `metadata` | anything else (string to string) |

### What is recorded without you doing anything

Every library event (sign-up, sign-in and its failures, sessions, factors, passwords, roles, users, API keys, policies, rate
limits, refused access) goes to the logger `tsk.auth.audit` (one forgery-proof line each) and to the append-only table
`tsk_auth_audit_event` (migrations V17 and V18; a Mongo collection with the Mongo adapter), whichever event publisher the
application uses. Beyond the events that existed before:

| Event | When |
|---|---|
| `ADMIN_ACTION_DENIED` | an administrative action was refused (the actor, the target and the reason) |
| `ACCESS_DENIED` | a request was refused by `@Authorize` (the engine's reason is kept here and never sent to the client) |
| `BACKUP_CODES_VIEWED`, `STEP_UP_FAILED` | backup codes were read; a password or second-factor confirmation failed |
| `IDENTITY_LINKED` | a social sign-in was attached to an existing account |
| `USERS_VIEWED`, `AUDIT_VIEWED`, `AUDIT_EXPORTED` | personal data was read; the trail was read; part of the trail was exported (when it started and when it ended, with the filters and the row count) |
| `RATE_LIMITED`, `SUBSCRIPTION_LIMIT_REACHED` | sign-up, second-factor message, session-cap and plan limits that stopped something |

Role grants and revocations carry the role, the scope and who gave or took it; suspend, restore and delete carry the status
before and after.

### Recording your own actions

Auditing an endpoint is a question separate from securing it, so it has its own annotation, `@Audited`:

```java
@PutMapping("/workspaces/{id}")
@Authorize("workspace:rename")
@Audited(action = "workspace.rename", subjectType = "workspace", subject = "id", scope = "id")
public Workspace rename(@PathVariable String id, @RequestBody Rename body) { ... }
```

* **Nothing to write for the common case.** An endpoint with `@Authorize` that changes something (POST, PUT, PATCH, DELETE) is
  recorded automatically as `"<METHOD> <path>"` with who, when and the outcome. Reads are not. A new endpoint cannot be forgotten.
* `@Audited` names the action, the kind of thing and which path variable or parameter holds its id and its scope. On a read it
  opts that read in. `@Audited(enabled = false)` keeps a secured, mutating endpoint out of the trail.
* `tsk.auth.audit.endpoints` changes the default: `secured-mutating` (default), `annotated` (only `@Audited`) or `none`.
* Left out on purpose: the library's own controllers (they record dedicated events with the details), refusals (401 and 403;
  `ACCESS_DENIED` already records them with the reason), and requests whose code recorded an entry itself.

*From what to what* is only known to your code, so say it there with the `AuditTrail` bean. One call, and the actor, address,
request and time are filled in:

```java
audit.record("workspace.rename").subject("workspace", id).scope(id).change("name", oldName, newName).commit();
audit.record("workspace.member.remove").subject("user", memberId).scope(projectId).meta("reason", "left the company").commit();
audit.record("report.generate").actor("system", "SYSTEM").commit();                    // work done by the application itself
audit.record("workspace.delete").subject("workspace", id).outcome("DENIED").commit();  // an attempt that was refused
```

When a request records an entry itself, the automatic one for that request is left out, so there is one entry per action. The
sample's `WorkspaceController` shows all of it.

### It does not slow the request down

Every entry is built on the request thread (a few attribute reads and one object) and put on a bounded queue; a background
thread writes the log lines and then the batch to the database in one round trip. The measured cost on the request thread is
tens of microseconds, against a budget of 5-10 ms, and the sample's test suite checks that an audited request is within 10 ms
of an unaudited one. Nothing is lost silently:

* the log line is written **before** the store, so a database outage still leaves the record in the log;
* a failed batch is retried (200 ms, then 800 ms), then reported, with the entries still in the log;
* if the queue is full (`queue-size` entries behind) the request thread writes the log line itself, never waits, and the
  overflow is counted and reported in the log at most every ten seconds;
* on shutdown the queue is drained for up to `shutdown-wait-ms`; the rest is written directly.

A process that is killed (not stopped) can lose what is still in the queue, at most `flush-interval-ms` worth of entries in
normal operation, and the log line for them has not been written either. If that is not acceptable for some events, set
`tsk.auth.audit.async.enabled=false`: every entry is then written on the request thread, before it returns.

### Who reads it, and how

| Endpoint | Needs | Use |
|---|---|---|
| `GET /v1/auth/admin/audit` | `system:audit` | search by `type`, `action`, `actor`, `userId`, `subjectType`, `subjectId`, `scope`, `outcome`, `from`, `to`; newest first, at most 100 per page |
| `GET /v1/auth/admin/audit/users/{userId}?as=actor\|subject\|any&from=&to=` | `system:audit` | everything one person did, had done to them, or both, in a period |
| `GET /v1/auth/admin/audit/export?format=csv\|ndjson&...same filters` | `system:audit-export` | the same search as a download, streamed, newest first, stopped at `export-max-rows` (default 100,000; say `from` and `to` to narrow it) |
| `GET /v1/auth/admin/audit/access?userId=&at=` | `system:audit` | what roles a person held at a past moment, replayed from the recorded grants and revocations |
| `GET /v1/auth/accounts/{id}/activity` | the person themselves | their own sign-ins and changes, and what administrators did to the account (without saying who) |

`system:audit` (read) belongs to `OWNER`, `ADMIN` and `AUDITOR`; **`system:audit-export` only to `OWNER` and `AUDITOR`**, so an
administrator cannot take a copy of the record of their own actions away, and cannot grant the `AUDITOR` role (it holds
powers the administrator does not). `AUDITOR` can read and export everything and change nothing: it holds `system:audit`,
`system:audit-export` and `identity:user-read` (the gate to `/admin/**`) and no more. The OWNER assigns it:
`POST /v1/auth/admin/users/{id}/relationships {"role": "AUDITOR"}`. CSV cells that would run as a formula in a spreadsheet
are neutralised; exporting is itself recorded (`AUDIT_EXPORTED`) before any data leaves.

"Which user did what in the last six months" is
`GET /v1/auth/admin/audit/export?actor=<userId>&from=2026-04-01T00:00:00Z&to=2026-10-01T00:00:00Z`.

### Settings

`tsk.auth.audit.*` (see [chapter 3](03-configuration.md#audit-trail)): `enabled`, `log`, `store`, `exclude` (default
`API_KEY_USED`, one event per API call), `endpoints`, `export-max-rows`, `retention.*`, and `async.*`. A test fails the build
if a library event type is never raised anywhere, so a new type cannot be added and forgotten. Log lines cannot be forged:
line breaks and control characters in request-supplied values are replaced and long values cut.

### Retention and archive (off by default)

Without retention the audit table grows for ever. **It is off by default, and the application says so in the log at every start**
(`⚠ Audit retention is OFF ...`). Switch it on when you know how long you must keep the trail in the database:

```yaml
tsk:
  auth:
    audit:
      retention:
        enabled: true
        months: 36                 # the current month plus the 36 before it stay in the database
        archive:
          mode: s3                 # none | directory | s3
          s3: { bucket: my-audit-archive, prefix: audit/, region: eu-west-1, object-lock-days: 2555 }
          encryption:
            public-key: file:/etc/app/audit-archive-public.pem     # RSA 3072+, the private half is NOT on this server
          signing:
            provider: vault        # vault | aws-secret | local (development only)
            vault: { address: "https://vault.example.com:8200", token-file: /var/run/secrets/vault-token, key-name: audit-signing }
            public-key: file:/etc/app/audit-signing-public.pem     # checks every new archive right after it is signed
```

**What happens.** A job checks every six hours. For each month that has fallen out of the window (with 36 months, in October 2026,
October 2023 is the oldest month kept; September 2023 and before are due), oldest first, it: claims the month in a register table
(so two instances never do the same month), writes the month as an archive file, stores it, confirms it is there, records it in the
register, and **only then deletes the month's rows**. A failure at any step leaves the rows in place and is retried at the next
check, and a later month is never archived ahead of an earlier one. A crash between "stored" and "deleted" is finished by the next
run without a second archive. Each outcome is an `AUDIT_ARCHIVED` event, so a failed month is visible in the trail and to alerting.

**Where a month goes (`archive.mode`).**

| Mode | What happens to the month |
|---|---|
| `s3` | An archive file in the bucket (key `prefix + audit-YYYY-MM.tska`), uploaded with a SHA-256 checksum and read back to confirm its size. With `object-lock-days` the object is written under S3 Object Lock in compliance mode: nobody, the account root included, can change or delete it until the period ends. The bucket must have Object Lock enabled. |
| `directory` | An archive file in a folder (`archive.directory.path`), read-only once stored. Put the folder on storage the application cannot delete from if you can. |
| `none` | **Deleted with no backup.** Only the month, its row count and a hash of its entries stay in the register. This is the default when retention is switched on without a destination, and the log warns about it every start. |

**What the archive file is.** Not a zip and not JSON that anyone can open. Each month is one file: the entries (one JSON object per
line, newest first), compressed, then **encrypted with AES-256-GCM** in 1 MiB chunks with a random key per file. That key is wrapped
with the RSA public key you configure, so the application can write archives but cannot read the old ones. Every chunk is
authenticated and bound to its position, so a chunk cannot be changed, moved, repeated, cut off the end or taken from another file
without decryption failing. A readable **manifest** (month, row count, first and last time, hashes, key ids, the hash of the
previous month's manifest) is **signed** with your signing key. A test changes every single byte of an archive in turn and
requires each change to be detected.

**Why it cannot be forged.** To make an altered file pass, someone would have to produce a signature, which needs the private
signing key. That key lives in a vault:

| `signing.provider` | The key | Notes |
|---|---|---|
| `vault` | stays inside HashiCorp Vault (Transit, `ecdsa-p256`); the manifest goes to Vault and only the signature comes back | The application's role needs only `update` on `transit/sign/<key>/sha2-256`; Vault's audit log records every use. The token is read from `token-file` on every call, so a Vault Agent can renew it. |
| `aws-secret` | read from AWS Secrets Manager (PKCS#8 PEM) into memory for the moment of signing | The role needs only `secretsmanager:GetSecretValue` on that secret; CloudTrail records each read. AWS KMS signing (the key never leaves) is the same idea and is added the same way. Azure Key Vault and GCP: provide an `AuditSigner` bean. |
| `local` | a key file | Development only; the log warns. |

Three further defences: the **month chain** (each manifest carries the hash of the previous month's manifest, so a deleted,
replaced or inserted month breaks the chain); the **register** in your database, which keeps each archive's file hash, manifest hash
and signature after the rows are gone, so a file on cold storage can be checked against a record the file cannot touch; and, for S3,
**Object Lock**, which stops the file being replaced at all. Archives are checked against the register hashes and the signing
key's public half before they are shown anywhere.

**Making the keys.**

```bash
# archives are encrypted for this key: keep the private half in a safe, not on the application server
openssl genrsa -out audit-archive-private.pem 3072
openssl rsa -in audit-archive-private.pem -pubout -out audit-archive-public.pem

# signing: in Vault (the key never leaves)
vault secrets enable transit
vault write -f transit/keys/audit-signing type=ecdsa-p256
vault read -field=keys transit/keys/audit-signing        # the public key to put in signing.public-key
# policy for the application:  path "transit/sign/audit-signing/sha2-256" { capabilities = ["update"] }
```

**Checking and reading an archive** (this is the code the future viewer tool is built on):

```java
ArchiveReader.Verification v = ArchiveReader.verify(file, signingPublicKey, registerFileSha256, registerManifestSha256);
if (!v.valid()) { /* v.problems() says what is wrong */ }
long rows = ArchiveReader.read(file, archivePrivateKey, signingPublicKey, line -> { /* one JSON entry per line */ });
```

**Limits.** Retention needs a JDBC datasource (the register is a table, `tsk_auth_audit_archive`, migration V19); the Mongo store is
not supported by retention yet and the application refuses to start if you switch it on there. If the archive private key is lost the
archives cannot be read, so back it up like any other root key. A wrong or missing setting stops the application at start-up with a
message that names it, not a month later when the first archive is due. Reading archives back into a viewer is a separate tool, not
built yet.

### Not done by the library

* **Tamper-evidence of the live table.** The table has no update or delete path in the library, but someone with database access
  can edit it. Keep the database user of the application to `INSERT` and `SELECT`; ship the `tsk.auth.audit` log to write-once
  storage if you need more. (Archived months are protected as described above.)
* **Personal data.** The trail holds addresses, device strings and user ids. Retention bounds how long it stays in the database; the
  archives are encrypted, but decide how long you may keep them too (S3 lifecycle rules, object-lock-days).
* **Services behind the gateway.** `auth-audit` does not need the starter: a service that only uses `auth-downstream` can add
  `auth-audit` (and a datasource) to get `@Audited` and `AuditTrail`, with the caller taken from the gateway's identity. (Not yet
  exercised by the sample, which runs the audited application inside the auth service.)
* **Events that belong to your code.** `USER_DEACTIVATED` is raised by your user code, not the library. The subscription
  life cycle (renewed, expired, cancelled, payment failed, removed) is raised by `auth-subscription` when it is on.

## Rate limiting

This is where the library is thinnest, so it has its own section.

**What exists**
- Failed-login lockout (5 failures, 15 minutes, per IP and user) for password and MFA verification.
- Full account lock after 10 failures on one account from any addresses within an hour: every device is refused and
  every session ends until the owner enters a code emailed to them, completes a password reset, or an admin unlocks it.
- Failure-based limits for recovery, email verification, email change and API-client authentication.
- Request-count limits (`429`, `Retry-After`) for two cheap public endpoints: `GET /providers` and the username
  check. They are configurable (`tsk.auth.rate-limit.*`).
- Per-flow cooldowns for resending codes (SMS 30 s, email verification 60 s by default).

**What does not exist**
- There is **no global rate limiter** in the security chain.
- **Sign-up is limited per client address** (`tsk.auth.registration.max-per-ip`, default 20 an hour, `429` past it). That
  slows fake accounts and email floods from one address; it does not stop a spread-out attack, so keep a limit at your edge
  too. (An earlier version of this chapter said sign-up had no limit; the sample raises the limit so its test suite can
  create users.)
- I found no per-IP limit on token refresh or factor enrollment (refresh has reuse detection instead). I did not test them.
- The lockout numbers are configurable (`tsk.auth.session.lockout-*`, `account-max-failures`, `account-lock.*`).
- With the default in-memory tracker, counts are **per instance**. Behind several instances, use Redis (the Redis
  tracker exists) or enforce limits at the edge.

**What to do:** add a rate limit at your reverse proxy or gateway. A reasonable start: a strict limit on
`POST /v1/auth/accounts`, `POST /v1/auth/sessions`, `POST /v1/auth/recoveries` and `POST /v1/auth/verifications`,
and a looser global limit per IP. Set `tsk.auth.client-ip.trust-proxy` so lockout sees real IPs.

## Before you go live

1. **Secrets**: `TSK_MASTER_SECRET` (generated, stored in a secret manager, never in the repo, same on every
   instance), and the owner password.
2. **HTTPS everywhere**, `cookie.secure: true`, a real `cors.allowed-origins`, `client-ip.trust-proxy` with
   `trusted-proxy-cidrs` behind a proxy.
3. **Your own endpoints**: your security chain includes `JwtAuthFilter`; everything you did not mean to expose
   requires authentication.
4. **Your own ownership checks**: for every endpoint that takes an id, a test that user A cannot read or change
   user B's data. This is the most common real-world breach and the library cannot do it for you.
5. **Rate limits** at the edge (above), and Redis if you run more than one instance.
6. **Admin**: change the bootstrap owner password; treat `OWNER`/`ADMIN` accounts with a second factor.
7. **Test your real flows** on real devices and domains: WebAuthn (`rp-id` and `origins` must match exactly), social
   login redirect URIs, email links.
8. **Scan dependencies** and keep them current; run the library's tests in your CI.
9. **Get an independent review** before you serve the public. A custom authentication library maintained by one
   person has had far fewer eyes than established servers such as Keycloak or Spring Authorization Server, so plan
   for a penetration test or code review, or limit what it protects at launch.
10. **Logging and alerts**: watch for `Access denied`, lockout and `PORT_ERROR` log lines.

## Known gaps in one place

- No sharing, ownership, public visibility or hierarchy defaults ([Authorization](05-authorization.md)).
- No global rate limiter. Sign-up is limited per address, and failed sign-ins per address-and-user (10, fixed) and per account
  across all addresses (`tsk.auth.session.account-max-failures`, configurable).
- A service behind the gateway that uses `@Authorize` returns an empty `403` unless it adds its own exception advice
  (the library's lives in the full starter).
- Soft delete only.
- Access tokens outlive logout until they expire.
- SMS needs your own sender.
- `@Authorize` can be silently bypassed by annotating an interface or calling within the same class.
- Social login, API keys, WebAuthn, MongoDB and the gateway are implemented but were not exercised for this guide.

## Verdict

For an application that needs sign-up, login, sessions, a second factor, per-user data protection and
administrator roles, tsk-auth provides the necessary core and the parts I exercised behave correctly and fail
closed. It is **suitable to launch with**, provided you do the checklist above, in particular edge rate limiting,
your own ownership checks, and an outside review. It is **not yet a finished answer** for group sharing, public
visibility or compliance features such as hard deletion.
