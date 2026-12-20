# 4. Authentication

Authentication answers "who is this?". All paths below are relative to the API base path, `/v1/auth` by default.
The shape is resource-style: nouns such as `/sessions` and `/accounts`, no `/login` or `/logout` verbs.

## Endpoint map

| Method and path | Who | What |
|---|---|---|
| `POST /accounts` | public | Sign up. |
| `GET /usernames/{username}` | public | Is a username free? (rate limited) |
| `GET /providers` | public | Which login methods and social providers are enabled. Use it to draw your login page. `factorTypes` lists the second factors an account can enrol (empty without an MFA module). (rate limited) |
| `POST /sessions` | public | Start a login. |
| `POST /sessions/passkeys` | public | Start a sign-in with a passkey alone (only with `passkey-login.enabled`, otherwise `404`). |
| `POST /sessions/{loginId}/factors` | public | Submit a password, PIN, code or passkey answer. |
| `POST /sessions/{loginId}/challenges` | public | Ask for a challenge on another factor (second step). |
| `GET /sessions/{loginId}` | public | Where is this login? (poll while it is pending) |
| `POST /sessions/{sessionId}/tokens` | refresh cookie | Get a new access token. |
| `GET /sessions` | signed in | List my sessions. |
| `DELETE /sessions/{sessionId}` | signed in | End one session (log out this device). |
| `DELETE /sessions` | signed in | End all my sessions. `?exclude=current` or `?exclude={id}` keeps one. |
| `GET/PATCH/DELETE /accounts/{id}` | signed in, own id | Read, update or delete my account. Delete needs the account password in the body (`{"password": "..."}`), or for an account without a password a second-factor code in `X-Step-Up-Code`; it ends the account's sessions and voids its tokens. |
| `PUT /accounts/{id}/password`, `PUT /accounts/{id}/pin` | signed in, own id | Change password or PIN. |
| `POST/GET /accounts/{id}/credentials` | signed in, own id | Add or list credentials. |
| `PUT /accounts/{id}/email` | signed in, own id | Change email (needs `auth-mailer`). |
| `GET/POST /accounts/{id}/factors`, `PATCH/DELETE /accounts/{id}/factors/{factorId}` | signed in, own id | Second factors. |
| `POST /accounts/{id}/factors/{factorId}/challenges` | signed in, own id | Challenge for a step-up check. |
| `GET/POST /accounts/{id}/backupcodes` | signed in, own id, and a step-up code | Backup codes. |
| `GET /accounts/{id}/activity` | signed in, own id | My recent activity: sign-ins, password and factor changes, and what administrators did to the account (without saying who). Paged, newest first. |
| `POST /recoveries`, `POST /recoveries/validations`, `POST /recoveries/confirmations` | public | Forgot password. |
| `POST /verifications`, `POST /verifications/confirmations` | public | Email verification. |
| `POST /account-unlocks`, `POST /account-unlocks/confirmations` | public | Unlock an account that failed sign-ins locked, with an emailed code. |
| `/.well-known/jwks.json` | public | Public keys, for services that validate tokens. |

Any `{id}` in an account path must be the caller's own id; another id is a `403`.

## Signing up

```http
POST /v1/auth/accounts
{"email":"ana@example.com","password":"long-password-1"}
```

- Email and password are required; username and phone are optional.
- Password: at least 8 characters, at most 72 UTF-8 bytes.
- `201` on success, `400` for invalid fields, `409` if the email or username is taken.
- Reserved example domains (`example.com`, `*.test`) are rejected unless
  `tsk.auth.registration.allow-reserved-email-domains` is `true` (testing only).
- Extra fields of your own user class travel in the same body ([Custom user fields](07-custom-user.md)).

## Logging in

A login has its own short-lived id (starts with `ls`). The session it creates has another (starts with `SE`).

```
POST /sessions                     {identifier, method?}          → 201 {id, status:"pending", next:"PASSWORD"}
POST /sessions/{loginId}/factors   {value, type?, rememberMe?}    → 201 {status:"active", accessToken, sessionId, ...}
                                                                   or 200 {status:"mfa", factors, factorId, challenge?}
                                                                   or 202 {status:"pending"}   (an asynchronous step)
POST /sessions/{loginId}/challenges {factorId}                    → 200 {status:"mfa", ...}
GET  /sessions/{loginId}                                          → 200 | 410 (finished, expired or unknown)
```

- `identifier` is an email, username or phone number. `method` is `password` or `pin`; the server picks a default.
- Starting a login for an account that does not exist answers **exactly like** one that does. The difference only
  shows as a plain `401 Invalid credentials` when a factor is submitted. This prevents account enumeration.
- On success the response body carries `accessToken`, `sessionId`, `expiresInMs`, `userId`, `email`, `role` and
  `permissions`, and three cookies are set (below).
- Repeated failures lock the login out for a while (see [Security and coverage](08-security-and-coverage.md)).

### With a second factor

If the account has a second factor, the password step answers
`200 {"status":"mfa","id":"ls…","mfaType":"TOTP","factors":[{"id":"FA…","type":"TOTP","label":"phone"}],"factorId":"FA…"}`.
Pick a factor and submit again:

```
POST /sessions/{loginId}/factors   {"type":"TOTP","value":"123456","factorId":"FA…"}   → 201 active
POST /sessions/{loginId}/factors   {"value":"CGRBP-28JUQ"}                              → 201 active   (a backup code)
```

Factors that need a **challenge** first (SMS and email codes, a WebAuthn assertion) are requested with
`POST /sessions/{loginId}/challenges {"factorId":"..."}`; for SMS the answer is
`200 {"status":"mfa","mfaType":"SMS","challenge":{"phone":"+14*******23","sent":true,"expiresInSeconds":300},…}`, and then you
submit `{"type":"SMS","value":"073295","factorId":"FA…"}`.

Behaviors proven by the sample's tests ([`MfaIT`](../../sample/it/src/test/java/dev/tsk/sample/it/MfaIT.java)):
- The password alone no longer completes a login once a factor is active.
- A TOTP code that already completed a step cannot be used again (replay protection). The code that **confirmed**
  enrollment also counts as used, so the first login needs the next 30-second code.
- Each backup code works once. A wrong code answers `401 {"message":"Invalid MFA code"}`.
- Enrolling SMS needs a phone number (`{"type":"SMS","phone":"+14155550123"}`); the code is delivered to the
  application's `SmsSender`. The response masks the number.

### What the browser holds

| Cookie | Readable by scripts | Purpose |
|---|---|---|
| `_rf` | **no** (HttpOnly) | The refresh token. It alone can mint access tokens. |
| `_sid` | yes | The session id, an identifier only. |
| `XSRF-TOKEN` | yes | The CSRF token, see below. |

Your frontend keeps the **access token in memory** (not local storage) and sends it as
`Authorization: Bearer <token>`. When it expires, ask for a new one.

### Refreshing the access token

```
POST /sessions/{sessionId}/tokens        (cookies sent automatically)
X-XSRF-TOKEN: <value of the XSRF-TOKEN cookie>
→ 200 {"accessToken": "..."}
```

- The refresh cookie is what authenticates; the session id in the path must match it.
- The call is **CSRF-protected**: send the `XSRF-TOKEN` cookie's value in the `X-XSRF-TOKEN` header. Without it the
  call is refused.
- Each refresh rotates the refresh token. Replaying an old one is detected: the session is ended and the user gets a
  security email.
- The server forgives one case on its own: the token replaced in the last `tsk.auth.session.refresh-reuse-grace` (10 seconds
  by default). Two tabs refreshing at once, or a retry after a lost response, then each get a working token and nobody is
  signed out. An older token, or the same one after the window, is still treated as stolen. A frontend that refreshes
  once at a time (one request shared by all tabs) is still good practice, but nothing depends on it.
- After the session ends (logout, password reset), refresh answers `401`.

In a browser using `fetch`, send `credentials: "include"`.

### Logging out

`DELETE /sessions/{sessionId}` ends that device; `DELETE /sessions` ends all. The refresh token stops working
immediately. **An access token already issued stays valid until it expires** (5 minutes by default). Lower
`tsk.auth.jwt.access-expiry-ms` if you need a smaller window.

## Second factors

Enrolling is two steps and you must be signed in. Enrollment of the first factor also returns your backup codes.

```
POST  /accounts/{id}/factors               {"type":"TOTP","label":"My phone"}
        → 201 {"factor":{"id":"FA…","type":"TOTP","status":"PENDING",…},
               "setup":{"secret":"BASE32…","qrUri":"otpauth://totp/…"}}      render qrUri as a QR code
PATCH /accounts/{id}/factors/{factorId}    {"proof":"123456"}
        → 200 {"factor":{…,"status":"ACTIVE"}, "backupCodes":["CGRBP-28JUQ", … 10 codes]}   (only the first confirmed factor)
GET   /accounts/{id}/factors                                                    → list, no secrets
DELETE /accounts/{id}/factors/{factorId}   header X-Step-Up-Code: <code>         → remove (active factors need a step-up code)
```

| Type | Module | Notes |
|---|---|---|
| `TOTP` | `auth-provider-totp` | Authenticator apps. Replay of an already-used code is blocked. |
| `WEBAUTHN` | `auth-provider-webauthn` | Security keys and passkeys (built on the Yubico `webauthn-server` library). Set `rp-id` and `origins` exactly; credentials only work on those origins. **Test it on your real devices and your real domain.** |
| `SMS` | `auth-provider-sms` | Needs your own `SmsSender` bean; the default sends nothing (and shows the code in the log only in a `dev`/`local` profile). Send the number as `phone` when enrolling. |
| `EMAIL` | `auth-mailer` | A code sent by email. Send the address as `address` when enrolling. |

### Signing in with a passkey alone

Off by default. With `tsk.auth.providers.mfa.webauthn.passkey-login.enabled=true` (and WebAuthn enabled), keys
enrolled from then on are registered as discoverable passkeys that need the person's fingerprint, face or PIN, and a
person can sign in with one and nothing else:

```
POST /sessions/passkeys
        → 201 {"id":"ls…","status":"pending","next":"PASSKEY","challenge":{"publicKey":{…}}}
          pass challenge.publicKey to navigator.credentials.get(); allowCredentials is empty, so the browser
          offers the passkeys it holds for this site
POST /sessions/{id}/factors   {"value":"<the credential as JSON>","rememberMe":false}
        → 201 {"status":"active","accessToken":…}   (cookies set, as for any login)
        → 401 Invalid credentials                   (unknown passkey, wrong signature, inactive account: all alike)
        → 410                                        (the login was already answered or expired)
```

The server finds the account from the passkey's user handle and credential id, then checks the signature, the
challenge, the origin, that the person was verified, and that the signature counter went up. Each login answers
once. Because the passkey proves both possession and the person, no second factor is asked. Keys enrolled before
the setting was on are not discoverable: they stay second factors until the person enrolls a new one. Starting a
passkey sign-in counts against the same per-address limit as `POST /sessions`.

Backup codes are shared by all factors: `GET /accounts/{id}/backupcodes` lists the unused ones and
`POST /accounts/{id}/backupcodes` replaces the set. **Both need a step-up code** in the `X-Step-Up-Code` header (a current
code of any active factor, or a backup code): the codes get past the second factor, so an access token alone (five
minutes, and stealable) must not be enough to read them. For the same reason, **adding a factor to an account that already
has one needs the header too** (the first factor cannot: there is no code yet), as removing one always did.

**Other things a stolen access token must not be enough for.** Changing the password ends every other session of the
account (the device that changed it keeps its own). Deleting the account needs the password (or a code, see the table).
Setting a *first* password on a social-sign-in account (`POST /accounts/{id}/credentials`) needs a current second-factor
code in `X-Step-Up-Code`; an account with neither a password nor a second factor must set its first password through account
recovery, which proves the mailbox. `POST /accounts` is limited per client address (`429` with `Retry-After`), and so are the
second-factor messages the server sends for one user.

**API keys and machine tokens cannot manage the account.** A key signs in as its owner, so every `/accounts/{id}/...` route
and the sessions routes answer it `403` (a key scoped to read some data must not be able to delete the account behind it).
Sign in as the person to manage the account.

## Social login (Google, GitHub, and others)

1. Add `auth-provider-oauth2` **and** `auth-provider-oidc`, configure a provider
   ([Configuration](03-configuration.md#social-login)) and register
   `<tsk.auth.api-gateway-url>/login/oauth2/code/<id>` as the redirect URI in the provider's console.
2. Your login page calls `GET /providers` and shows a button for each enabled provider.
3. The button sends the browser to `/oauth2/authorization/<id>`. The provider authenticates the person and sends
   the browser back to the library, which signs them in and returns them to
   `tsk.auth.providers.oauth2.redirect-base-url`.
4. The browser now holds the refresh cookie; your frontend then calls the token endpoint to get an access token.

External accounts are linked to a user by `(provider, providerId)`; one external account belongs to one user, and a
user can have several. `/sessions` login with a password is still available if the account has one.
The social-login handshake is not demonstrated by the sample yet (its Angular app is an empty shell); follow the
steps above and the `Api` interfaces in the source.

## Forgot password and email verification

Both need `auth-mailer` and `tsk.email.provider` set to something other than `NONE` (see
[Configuration](03-configuration.md#email)). With `NONE` the verification routes answer `503`, and a recovery request
answers `202` but sends nothing.

```
POST /recoveries                    {"email":"..."}                    → 202, always the same reply
POST /recoveries/validations        {"token":"..."}                    → 200 usable | 400 bad or used | 410 expired (changes nothing)
POST /recoveries/confirmations      {"token":"...","newPassword":"..."} → 200 | 400 bad or used | 410 expired
POST /account-unlocks               {"email":"..."}                    → 202, always the same reply
POST /account-unlocks/confirmations {"email":"...","code":"123456"}   → 200 unlocked | 400 wrong, used or expired
POST /verifications                 {"email":"..."}                    → 202, always the same reply
POST /verifications/confirmations   {"token":"..."} or {"email":"...","code":"..."}  → 200 | 400 | 410
```

- The emailed link points at your **frontend**. Your page reads the token and POSTs it here. The token travels in a
  body, never in a URL path, so it stays out of access logs.
- A successful password reset ends every session of the account **and voids access tokens issued before it**. The reset
  link works once (`400 "Invalid or already-used reset link"` the second time).
- A locked account (too many failed sign-ins) can still ask for a reset link. Completing the reset also unlocks it,
  because redeeming the emailed link proves the owner. An admin can unlock it too by setting its status back to
  `ACTIVE` (`PUT /admin/users/{id}/status`); that also clears the failure count.
- `POST`, not `GET`, for confirmation, because mail scanners prefetch links and would burn the token.
- The sign-up email carries **both** a link (`…/auth/verify-email?token=…`) and a 6-character code. The link works from
  any browser, once (`200 {"verified":true,"refreshRequired":true}`, then `400 {"error":"invalid_token"}`). **The code works
  only in the browser that signed up**: it is bound to a cookie set at sign-up, so the same code from another browser is
  `400`. `refreshRequired` means the account's access token still says "not verified" until its next refresh.
- Unknown emails get the same `202` and body as known ones.
- Proven by [`EmailIT`](../../sample/it/src/test/java/dev/tsk/sample/it/EmailIT.java), which reads the messages from the
  sample's dev outbox.
- Set `tsk.auth.security.require-verified-email: true` to refuse unverified users everywhere.

## Machine-to-machine access

With `auth-provider-m2m` you can enable API keys and OAuth2 client credentials (`/oauth/token`). Both are off by
default. API-key principals carry `SCOPE_*` authorities, and `@Authorize` additionally checks those scopes.

## Errors

Errors use one shape:

```json
{"success": false, "message": "Invalid credentials"}
```

Validation failures add an `errors` object keyed by field. Authorization failures on `@Authorize` return
`403 {"success":false,"code":"ACCESS_DENIED","message":"You do not have permission to perform this action.","permission":"...","requestId":"..."}`
and the real reason is in the server log under the same `requestId`. An **invalid** token on the library's own paths is
`401`, and so is a request with **no** token at all to a protected library route (`AuthFlowIT.A12`). Your own routes
need a `401` entry point in your own security chain, as in the [Quick start](02-quick-start.md).

> **Older versions** answered a missing token on a protected library route with `302 Found` and `Location: /login` when
> the OAuth2 login modules were present (and `403` otherwise). A single-page app that followed the redirect landed on a
> 404. If you are on such a version, treat a `302` or `403` from the auth API as "not signed in".

## Reading the user in your own code

After the quick-start setup your controllers can take an `Authentication` argument:

```java
@GetMapping("/api/me-info")          // use any path you like
String info(Authentication auth) {
    String userId = auth.getName();                              // the user's id
    boolean admin = auth.getAuthorities().stream()
        .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));   // roles arrive as ROLE_<name>
    return userId;
}
```

Roles are `ROLE_<name>` authorities, permissions are plain authorities, and verified contact details arrive as
`EMAIL_VERIFIED` and `PHONE_VERIFIED`, so `@PreAuthorize("hasAuthority('EMAIL_VERIFIED')")` works with no database
call. A token issued before a user verified keeps the old value until its next refresh.
