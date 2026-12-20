# 1. Introduction

## What it is

tsk-auth is a set of Java libraries (Maven jars) that you add to a **Spring Boot 3** application. Once added, your
application has endpoints to sign up, log in, stay logged in, log out, recover a password, verify an email and add a
second factor. You write no login code; you configure it with `tsk.auth.*` properties.

It runs **inside your application**. There is no separate authentication server to deploy, unless you choose to
split one out behind a gateway (see [Gateway](06-gateway.md)).

Requirements: Java 21+, Spring Boot 3.2 to 3.5, and a database (PostgreSQL is the tested one; MongoDB is supported
through a second adapter).

## What you get

| Area | What it does |
|---|---|
| Sign-up and login | Email, username or phone as the identifier; password or PIN as the first factor. |
| Sessions | Short-lived access tokens (JWT, RS256) plus a refresh token kept in an HttpOnly cookie. Refresh rotates the token and detects reuse. Users can list and end their sessions. |
| Second factors | TOTP (authenticator apps), WebAuthn (security keys and passkeys), SMS codes, email codes, and shared backup codes. |
| Social login | Google, GitHub, Facebook and any OpenID Connect provider (Microsoft, Okta, and others). |
| Account recovery | Forgot-password by email, email change, email verification and invitations. |
| Machine access | API keys and OAuth2 client credentials (optional). |
| Protection | Lockout after repeated failures, a decoy for unknown accounts, a CSRF cookie, safe error bodies. |
| Authorization | Roles, permissions per resource, and an optional policy layer. See [Authorization](05-authorization.md). |
| Events | Auth events can be published to Kafka. Optional. |
| Gateway support | A Spring Cloud Gateway filter that validates tokens, and a small module for services behind it. |

## What you do **not** get

Be clear about these before you decide:

- **It does not secure your own endpoints for you.** The library's security only covers its own paths. You add one
  Spring Security configuration for your routes (shown in the [Quick start](02-quick-start.md)).
- **No "who owns this record" logic.** There is no owner field, no automatic owner grant, and no sharing or
  "public" visibility. Ownership checks in your own code remain your job (see [Authorization](05-authorization.md)).
- **No global request rate limiter.** There is lockout for failed logins and a few limits on public endpoints. Put a
  rate limit at your proxy or gateway as well.
- **SMS needs your sender.** Only a stub ships (it shows codes in the log only for `dev`/`local`), so no real SMS leaves your server until you provide a
  `SmsSender` bean.
- **No admin UI.** There are admin endpoints, but no ready dashboard.
- **Not independently audited.** See [Security and coverage](08-security-and-coverage.md).

## How the pieces fit

```
your app (Spring Boot)
 ├─ auth-spring-boot-starter      ← the one dependency that wires everything
 │    └─ auth-audit               ← the audit trail: on by default, optional (see below)
 ├─ auth-adapter-jpa              ← where users and sessions are stored (or auth-adapter-mongo)
 ├─ auth-provider-credential      ← password and PIN login
 ├─ auth-provider-totp / -webauthn / -sms   ← optional second factors
 ├─ auth-provider-oauth2 / -oidc  ← optional social login
 └─ auth-mailer (+ tsk-email)     ← optional email: verification, recovery, invitations
```

You add only what you need. A minimum working setup is the starter, one storage adapter and the credential
provider.

**The audit trail is a module of its own** (`auth-audit`). The starter brings it, and it is **on by default**. If you do not
want it, set `tsk.auth.audit.enabled=false` and the library is transparent again: nothing is recorded, nothing is written to
the database, the audit endpoints do not exist and the `AUDITOR` role is not created. You can also keep it out of the build
altogether (an `<exclusion>` on `auth-audit` under the starter in your POM); it then has no tables either.

## Words used in this guide

- **Access token** — a short-lived signed token your frontend sends as `Authorization: Bearer ...` on each request.
- **Refresh cookie** — a long-lived HttpOnly cookie (`_rf`) used only to get a new access token. Scripts cannot read it.
- **Factor** — one proof of identity: a password, a code from an app, a security key.
- **Provider** — a module that supplies a login method or factor.
- **Resource** — something in your application that needs protecting, for example a document or an agent.
