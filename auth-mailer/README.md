# auth-mailer

Connects tsk-auth to the standalone [`tsk-email`](../tsk-email/README.md) library. Everything that knows about
authentication lives here; `tsk-email` knows nothing about it. Optional: with this module absent, nothing changes
(forgot-password returns its generic 200 and sends nothing, the verification endpoints answer 503).

**Build order:** `tsk-email` first (`mvn -f tsk-email/pom.xml install`), then everything else, or just `mvn install`
at the root, which builds both.

## What it does

| Feature | How |
|---|---|
| Forgot-password, magic link, OTP mail | Implements `AuthNotificationPort` (sends in the background). |
| Email verification | Implements `EmailVerificationPort`; sends after the registration transaction commits. |
| Account and security mail | Decorates `AuthEventPublisher`; severity decides who gets what (below). |
| "Your account is ready" mail | Sent after the address is verified (immediately at sign-up when verification is off). |
| One-click unsubscribe | `POST /auth/notifications/unsubscribe` with a signed token. |
| Editable wording | OWNER-only editor under `/auth/admin/email/templates`, draft then publish. |

## Email verification in detail

Link, code or both (`mode`, default `BOTH`; either verifies). What is stored and checked:

- **Link**: 256-bit random, only its SHA-256 stored, single use, bound to the user and the address it was issued for.
- **Code**: default 6 characters, letters and digits that cannot be confused (no 0/O/1/I/L, no vowels), no repeated adjacent
  letters. Only a keyed hash is stored, and it covers the user **and a challenge handle** that the browser which asked for the
  code received in an HttpOnly cookie, so a code read from a mailbox is useless from another device. Every attempt counts; the
  code is burned after 5 wrong tries; typed codes are read case-insensitively.
- **Optional check digits** (`K7M3QD-4821`): a keyed check the server recomputes on every attempt.

```yaml
tsk.auth.email-verification:
  mode: BOTH                 # LINK | CODE | BOTH
  code:
    length: 6                # 4-10
    charset: ALPHANUMERIC    # or DIGITS
    no-repeat-letters: true
    challenge-handle: true   # bind the code to the requesting browser
    handle-same-site: Lax    # None for a cross-site frontend (needs HTTPS)
    check-tag-length: 0      # 4 shows K7M3QD-4821; 0 is off
```

All the decisions behind these defaults are in `docs/explanations/email-verification-decisions.md`.

## Account invitations

`POST /auth/admin/invitations {"email","name"}` (needs `identity:user-create`) creates an account with no password, returns the
**link once** for you to hand over, and emails the **code** to the person. `POST /auth/invitations/accept {"token","code","password"}`
(public) needs both plus a password of their own (8+ characters, at most 72 bytes); it marks the address verified and sends the
welcome mail. Valid for `tsk.auth.email.invitation.expiry-hours` (72). Without a code the link is useless and without the link
the code is, and the code is burned after 5 wrong tries.

## Configuration

```yaml
tsk:
  email:                              # delivery: see tsk-email's README
    provider: smtp
    from-address: you@gmail.com
    branding: { app-name: My App, support-url: https://myapp.example.com/help }
  auth:
    jwt.master-secret: ${MASTER_SECRET}     # signs unsubscribe links, keys the verification-code hash
    email:
      secure-account-url: https://app.example.com/security   # "secure your account" link on critical alerts
      login-url: https://app.example.com/login                # button in the welcome mail
      preferences-hint: "Don't want these emails? ..."        # optional; the default is shown in MailerProperties
      alerts.enabled: true
      unsubscribe:
        enabled: true
        page-url: https://app.example.com/unsubscribe         # your page: reads ?token= and POSTs it to the endpoint
        one-click-url: https://api.example.com/auth/notifications/unsubscribe   # optional: List-Unsubscribe headers
        token-expiry-days: 30
    email-verification:
      required: SOFT                  # OFF | SOFT
      mode: LINK                      # LINK | CODE | BOTH
      url-base: https://app.example.com
      link-path: /auth/verify-email   # your page that POSTs the token to /auth/verify-email
```

Startup fails with a message naming what to set when something needed is missing (frontend URL, unsubscribe page,
master secret). Setting `unsubscribe.enabled=false` sends only the preferences hint.

## Which events become mail

`EventSeverityPolicy` rates every event and `EmailAlertPolicy` decides per user: **CRITICAL is always emailed and cannot be
turned off; ZERO is never emailed;** LOW and MEDIUM are emailed when at or above the user's own threshold (or
`tsk.auth.notifications.default-email-level`, MEDIUM). Both come from `auth-notifications` when it is present and are
built from the same properties otherwise. On top of that:

- sent to a **verified address** only, while verification is active;
- **deduplicated** per user and kind (account-locked hourly, the rest every ten minutes), so triggering events cannot be
  used to mail-bomb someone;
- `USER_CREATED` (MEDIUM) waits for verification: sign-up sends the verification mail, the welcome follows once verified.
  Re-verifying a new address after an email change sends no welcome.

Footers are fixed by code, not by the template, so editing wording cannot remove them:

- **LOW/MEDIUM**: the preferences hint plus the unsubscribe link, and `List-Unsubscribe` / `List-Unsubscribe-Post` headers
  when `one-click-url` is set.
- **CRITICAL**: a "security notice, sent regardless of your settings" line and a secure-your-account link. Never an
  unsubscribe link.
- Verification, password reset, magic link and one-time-code mail are transactional and carry neither.

### Unsubscribe

The link carries an HMAC-signed, expiring, single-purpose token (key derived from the master secret; nothing stored).
The endpoint is public (the recipient may not own an account they can sign in to), POST only (link prefetchers fetch GET),
and sets the user's threshold to **CRITICAL**, the lowest they can go. Say "critical security alerts only" on your page,
never "no more emails". Repeating it is harmless.

## Editing the wording (OWNER only)

Every message is a template with `{{path.to.value}}` placeholders over the data it is given (`{{user.name}}`,
`{{event.location}}`, `{{link}}`), plus `{{#if value}}...{{/if}}`. `GET /auth/admin/email/templates/schema` lists every
message and the fields it accepts. Only the **body** is editable; the header, footer and support link are the layout.

```
PUT    /auth/admin/email/templates/{key}/draft      {"subject":"...","html":"...","text":"..."}
POST   /auth/admin/email/templates/{key}/preview    render with sample data
POST   /auth/admin/email/templates/{key}/test-send  mail the sample to your own address
POST   /auth/admin/email/templates/{key}/publish    {"version": 3}   (omit to publish the draft; an older version = rollback)
DELETE /auth/admin/email/templates/{key}/published  back to the built-in wording
```

Access is `@Authorize("system:ownership")`, held by the single OWNER account only. Drafts and publishes are validated
(unknown fields, a missing verification link, unbalanced blocks, scripts, size) and audited (`EMAIL_TEMPLATE_UPDATED`,
`EMAIL_TEMPLATE_PUBLISHED`). A published template that later fails to render falls back to the built-in one rather than
dropping the mail. You can also drop files into `tsk.email.templates.location` (see tsk-email), or supply your own
`TemplateSource` bean.

## Email change

`PUT /auth/account/email` (in auth-autoconfigure) warns first, then on `confirm: true` plus the current password it changes
the address, marks it unverified, ends every session and live access token, tells the **old** address, and sends this
module's verification mail to the new one. Accounts from a social/OIDC provider cannot use it.
