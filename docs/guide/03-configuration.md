# 3. Configuration

Everything is configured with Spring properties under `tsk.auth.*`. Each value can be set in `application.yml`, or
as an environment variable (`tsk.auth.jwt.access-expiry-ms` becomes `TSK_AUTH_JWT_ACCESS_EXPIRY_MS`).

The defaults are meant to be safe. Most apps only set the few values marked **required** or **production**.

> This page was checked against the code. The source of truth for each property is the `*Properties` class of its
> module (for example `AuthProperties.java`).

## The short list

| Setting | Required? | What to put |
|---|---|---|
| `tsk.auth.jwt.master-secret` | **required** | `openssl rand -base64 32`. Pass it as an environment variable. Same value on every instance, same value every run. |
| `tsk.auth.bootstrap.owner.email` / `.password` | **required** | The first administrator, created at startup. Startup fails if either is empty. |
| `spring.datasource.*` | **required** | PostgreSQL connection. |
| `tsk.auth.cookie.secure` | production | Leave `true` (the default). Set `false` only for local plain-http testing. |
| `tsk.auth.cors.allowed-origins` | production | The exact origin(s) of your frontend. |
| `tsk.auth.client-ip.trust-proxy` | production | `true` only when a reverse proxy you control sets the client IP header. |

## Database and migrations

- Add `auth-adapter-jpa`, `spring-boot-starter-data-jpa`, `flyway-core`, `flyway-database-postgresql`, and the
  PostgreSQL driver. Set `spring.jpa.hibernate.ddl-auto: none`.
- The adapter runs **its own Flyway** (migrations in `db/tsk-auth/migration`, history table
  `flyway_schema_history_auth`), so it never collides with your app's own migrations. It runs at startup, before
  Hibernate starts.
- It only runs if `flyway-core` is on the classpath.
- **Optional modules bring their own migrations** into the same folder from their own jar (`auth-notifications`, `auth-audit`), so an
  application without a module has none of its tables. They run out of order, so a module added to an application later (its
  numbers are lower than ones already applied) is still applied.
- **Your own migrations need your own `Flyway` bean.** The adapter's bean makes Spring Boot's automatic Flyway back
  off, so files in `db/migration` silently never run. Declare a bean with its own location and history table, make it
  `@DependsOn("tskAuthFlyway")`, and baseline at version `0`. The full recipe, and the reason for each part, is in
  [chapter 7](07-custom-user.md#3-run-your-migration-with-your-own-flyway-bean).
- **Any SQL database.** The migrations are one set of standard SQL; the few column types that differ come from
  `tsk.auth.jpa.schema.placeholders.*` or a `TskSqlSchemaPlaceholders` bean, with defaults for PostgreSQL, MySQL,
  MariaDB and H2.
- Users, sessions, signing keys, relationships and roles live in tables prefixed `tsk_auth_`. Your own user class can
  use its own table (see [Custom user fields](07-custom-user.md)).
- MongoDB-compatible databases: use `auth-adapter-mongo` instead of the JPA adapter. Use one or the other. For a
  database without collations, partial or TTL indexes (for example FerretDB), set
  `tsk.auth.adapter.mongo.compatibility: basic`.

## Tokens and sessions

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.jwt.master-secret` | none | Encrypts the signing keys and cookie keys stored in the database. **Lose it or change it and existing sessions stop working** (the log says "wrong master secret?"). |
| `tsk.auth.jwt.access-expiry-ms` | `300000` (5 min) | Lifetime of an access token. |
| `tsk.auth.jwt.refresh-expiry-ms` | `604800000` (7 days) | Refresh lifetime when the user ticks "remember me". |
| `tsk.auth.jwt.refresh-expiry-short-ms` | `14400000` (4 h) | Refresh lifetime otherwise. |
| `tsk.auth.session.max-concurrent` | `10` | Active sessions allowed per user. |
| `tsk.auth.session.reuse-detection` | `auto` | Where the version of each session's newest refresh token is kept, which is how reuse of a stolen, already-used refresh token is noticed. `auto`: Redis if a `StringRedisTemplate` exists, otherwise memory (with a startup warning). `memory`: per instance, lost on restart. `redis`: shared. `db`: on the session row (JPA or Mongo adapter): correct with any number of instances and across restarts, one extra small UPDATE per refresh. |
| `tsk.auth.session.refresh-reuse-grace` | `10s` | How long a refresh token that was just replaced may still be used without counting as reuse, so two tabs refreshing at once, or a retry after a lost response, do not sign the user out. Measured on the server from the moment the token was replaced (by the Redis server's clock, or the session row's time with `db`). Only the token replaced last qualifies; anything older, or later, still ends the session and sends the security email. `0` switches it off; a negative value fails startup; more than a minute logs a warning. With the `db` mode on JPA, needs migration V21 (`refresh_version_at`; it was V17 before 1.0, which clashed with the audit module). |
| `tsk.auth.session.account-max-failures` | `10` | Failed sign-ins on one account, from any addresses, within the window below, after which the account is locked on every device and its sessions end. The owner gets an emailed code that unlocks it (`POST /account-unlocks/confirmations`); a completed password reset or an admin setting the status back to `ACTIVE` unlocks it too. With `account-lock.enabled=false`, only devices the user is not already signed in on are refused, until the window ends. `0` switches it off. |
| `tsk.auth.session.account-failure-window` | `1h` | The window for the setting above. |
| `tsk.auth.session.account-lock.enabled` | `true` | Lock the account on every device until the emailed code is entered. Needs a mail sender (auth-mailer) to deliver the code; without one, an administrator has to set the account back to `ACTIVE`. |
| `tsk.auth.session.account-lock.code-ttl` | `15m` | How long an unlock code works. |
| `tsk.auth.session.account-lock.max-code-attempts` | `5` | Wrong codes before the code is thrown away. |
| `tsk.auth.session.account-lock.request-limit` | `5` | Unlock-code requests per email address within the window below. |
| `tsk.auth.session.account-lock.request-window` | `15m` | The window for the setting above. |
| `tsk.auth.session.mfa-max-sends` | `10` | Messages that cost something (SMS or email second-factor codes) the server sends per user within the window below, counting sign-in challenges and enrolment. Past it nothing is sent (challenge answers `sent: false, limited: true`; enrolment answers `429`). `0` switches it off. |
| `tsk.auth.session.mfa-send-window` | `1h` | The window for the setting above. |
| `tsk.auth.registration.max-per-ip` | `20` | Sign-ups per client address per window; past it `POST /accounts` answers `429` with `Retry-After`. Generous because a shared office or mobile network is one address. `0` switches it off. |
| `tsk.auth.registration.window` | `1h` | The window for the setting above. |

Access tokens are signed with RS256. Keys rotate; the public keys are served at `/.well-known/jwks.json`. Every
refresh issues a new refresh token, and re-using an old one is detected.

## API path

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.api.base-path` | `/v1/auth` | Where every library endpoint is mounted, for example `/v1/auth/sessions`. Not applied to `/.well-known/*`, `/oauth/token` or the OAuth browser-flow paths (`/oauth2/authorization/{id}`, `/login/oauth2/code/{id}`), because those are registered with outside providers. |

## Cookies

The refresh token travels in an HttpOnly cookie. Cookie settings are the most common source of "it works in
Postman but not in the browser".

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.cookie.name` | `_rf` | The refresh cookie. Scripts cannot read it. |
| `tsk.auth.cookie.session-id-name` | `_sid` | A readable companion cookie holding only the session id (never a secret). |
| `tsk.auth.cookie.secure` | `true` | Send only over HTTPS. |
| `tsk.auth.cookie.same-site` | `Strict` | Use `Lax` if your login starts from another site (social login redirects need it). |
| `tsk.auth.cookie.domain` | none | Leave empty for a host-only cookie. |
| `tsk.auth.cookie.path` | the API base path | Path of the refresh cookie. `/v1/auth` sends it to the auth endpoints and nowhere else. |
| `tsk.auth.cookie.session-id-path` | same as `path` | A single-page app served from `/` needs `/` here so its scripts can read `_sid`. |

A third cookie, `XSRF-TOKEN`, is readable by scripts. The token-refresh call must echo its value in an
`X-XSRF-TOKEN` header (see [Authentication](04-authentication.md)).

## CORS

CORS decides which web origins may call your API from a browser.

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.cors.enabled` | `true` | Set `false` when a gateway or proxy in front already adds CORS headers. Two owners cause the duplicate-header error "Access-Control-Allow-Origin contains multiple values". |
| `tsk.auth.cors.allowed-origins` | none | List your frontend origins exactly, for example `https://app.example.com`. |
| `tsk.auth.cors.allow-credentials` | `true` | Needed for the cookies. |
| `tsk.auth.cors.max-age` | `3600` | Seconds a browser may cache the preflight answer. |

## Client IP and proxies

Lockout and rate limits key on the client IP.

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.client-ip.trust-proxy` | `false` | Behind a reverse proxy set `true`, otherwise every user looks like the proxy's IP. |
| `tsk.auth.client-ip.trusted-header` | `X-Forwarded-For` | The header your proxy sets. For `X-Forwarded-For` the address is the last entry that is not one of your proxies (entries on the left are written by the client and are never used); a value that is not an IP address is ignored. |
| `tsk.auth.client-ip.trusted-proxy-cidrs` | empty | Proxy networks beyond the built-in private ranges (10/8, 172.16/12, 192.168/16, loopback, link-local, IPv6 loopback and unique-local); IPv4 and IPv6 blocks are accepted. The header is only read when the connection comes from one of these networks. Put a CDN's ranges here, or its edge address is what you get as the client IP. |

## Audit trail

Every auth event, and every action your application records, is written to the log `tsk.auth.audit` and, when a store exists,
to a table or collection that administrators read and export at `GET /v1/auth/admin/audit`. See
[chapter 8](08-security-and-coverage.md#the-audit-trail).

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.audit.enabled` | `true` | `false` makes the library transparent: no recording, no writer thread, no endpoints, no `AUDITOR` role. The module (`auth-audit`, brought by the starter) can also be left out of the build. |
| `tsk.auth.audit.log` | `true` | Write each entry as one line to the logger `tsk.auth.audit` (a failed one as WARN). |
| `tsk.auth.audit.store` | `auto` | `auto`: the table `tsk_auth_audit_event` for a JPA application (needs migrations V17 and V18), the collection for the Mongo adapter, otherwise the log only. `none`: the log only, no stored trail and no read endpoints. `db`: require the table and refuse to start without one. |
| `tsk.auth.audit.exclude` | `API_KEY_USED` | Event types left out of the trail (they are still sent to Kafka and the like). One per API call by default would drown the rest. |
| `tsk.auth.audit.endpoints` | `secured-mutating` | Which endpoints without `@Audited` are recorded: `secured-mutating` (those with `@Authorize` that POST, PUT, PATCH or DELETE), `annotated` (only `@Audited`), `none`. |
| `tsk.auth.audit.export-max-rows` | `100000` | The most rows one export contains. |
| `tsk.auth.audit.async.enabled` | `true` | Write off the request thread. `false` writes every entry before the request returns (slower, nothing is ever queued). |
| `tsk.auth.audit.async.queue-size` | `10000` | Entries that may wait for the writer. A full queue never blocks a request: the entry goes to the log only and the overflow is reported. |
| `tsk.auth.audit.async.batch-size` | `200` | Entries written to the database in one round trip. |
| `tsk.auth.audit.async.flush-interval-ms` | `250` | How long the writer waits for more entries before writing what it has. |
| `tsk.auth.audit.async.shutdown-wait-ms` | `10000` | How long a clean shutdown waits for the queue to drain. |
| `tsk.auth.audit.retention.enabled` | `false` | **Off by default; the start-up log warns ⚠ that the table keeps growing.** `true` keeps the last `months` months in the database and moves older months out, once a month. Needs a JDBC datasource (migration V19). |
| `tsk.auth.audit.retention.months` | `36` | The current month plus this many before it stay in the database. |
| `tsk.auth.audit.retention.check-interval` | `PT6H` | How often the job looks for a month that is due. |
| `tsk.auth.audit.retention.start-delay` | `PT1M` | How long after start-up the first check waits. |
| `tsk.auth.audit.retention.archive.mode` | `none` | `none`: due months are **deleted with no backup** (warned in the log); `directory`: an encrypted, signed file in a folder; `s3`: the same in an S3 bucket. |
| `tsk.auth.audit.retention.archive.work-dir` | system temp | Where an archive is built before it is stored. |
| `tsk.auth.audit.retention.archive.directory.path` | | The folder for `mode=directory`. |
| `tsk.auth.audit.retention.archive.s3.bucket`, `.prefix`, `.region` | | The bucket for `mode=s3` (default AWS credential chain). |
| `tsk.auth.audit.retention.archive.s3.object-lock-days` | `0` | Above 0: each object is written under S3 Object Lock (compliance mode) for this many days; the bucket needs Object Lock enabled. |
| `tsk.auth.audit.retention.archive.s3.storage-class` | bucket default | For example `GLACIER` or `DEEP_ARCHIVE`. |
| `tsk.auth.audit.retention.archive.encryption.public-key` | | RSA public key (3072+ bits) archives are encrypted for, as PEM or `file:/path`. Required with `directory` or `s3`. The private key must not be on the application server. |
| `tsk.auth.audit.retention.archive.encryption.key-id` | key fingerprint | Names the key in each archive (for rotation). |
| `tsk.auth.audit.retention.archive.signing.provider` | | `vault`, `aws-secret` or `local` (development). Required with `directory` or `s3`, unless you provide an `AuditSigner` bean. |
| `tsk.auth.audit.retention.archive.signing.key-id` | derived | Names the signing key in each archive; include a version when you rotate. |
| `tsk.auth.audit.retention.archive.signing.public-key` | | PEM or `file:`; when set, each new archive is verified against it right after signing (catches a wrong key at the first month). |
| `tsk.auth.audit.retention.archive.signing.vault.address`, `.token` or `.token-file`, `.namespace`, `.mount` (`transit`), `.key-name`, `.algorithm` (`SHA256withECDSA`) | | HashiCorp Vault Transit signing: the key never leaves Vault. |
| `tsk.auth.audit.retention.archive.signing.aws-secret.secret-id`, `.region` | | The Secrets Manager secret holding the PKCS#8 PEM signing key. |
| `tsk.auth.audit.retention.archive.signing.local.private-key` | | PEM or `file:`; development only. |


## Username filter (Bloom filter)

"Is this username taken?" and "sign in as this username" are asked a lot, mostly about names that do not exist. A Bloom
filter in front of the user store answers "certainly never used" without touching the database, and passes "maybe" on to the
database, which has the last word, so it can never make a taken name look free. It is on by default and filled from the
existing users in the background at start-up; **until that finishes it is not believed**, and every lookup goes to the database.

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.username-filter.enabled` | `true` | `false` sends every username lookup to the database. |
| `tsk.auth.username-filter.store` | `auto` | Where the filter lives. `auto`: Redis if a `StringRedisTemplate` exists, otherwise memory. `memory`: this instance only, lost on restart. `redis`: one shared bitmap, survives restarts. `db`: shared and persistent in the table `tsk_auth_bloom_bit` (JPA adapter migration, needs a `JdbcTemplate`; one row per set bit, so about users x hashes rows). Choosing `redis` or `db` without what it needs stops the start-up. |
| `tsk.auth.username-filter.bits` | `16777216` | The container size in bits (2 MiB). Between 1,024 and 4,294,967,295 (memory: at most 2,147,483,647). |
| `tsk.auth.username-filter.hashes` | `7` | k: how many bits one username sets (1 to 64). |
| `tsk.auth.username-filter.name` | `usernames` | Names the filter in Redis and in the table. The size and k are part of the key, so changing them starts an empty filter that the next start-up fills. |
| `tsk.auth.username-filter.warm-up` | `true` | Fill the filter from the existing users after start-up. Turn off only for a Redis or database filter that is already full; with `memory` it is refused (an empty filter would call every taken username free). |
| `tsk.auth.username-filter.warm-up-page-size` | `500` | Users read per page while filling. |

**Choosing the size.** For n usernames the chance that an unused name is reported as "maybe" is about `(1 - e^(-k*n/bits))^k`.
With the defaults it stays under 1% up to roughly 1.7 million names and under 0.1% up to about a million. A false positive
costs one ordinary lookup, so a filter that is too small is slower, never wrong. The start-up log prints the rate at 100,000
names. Names that are renamed or deleted stay in the filter (more false positives, never fewer taken names found).

**Several instances:** the memory filter is per instance, so one instance may not yet know a name another just took (the
database's unique key still refuses the duplicate). Use `redis` or `db` when more than one instance runs. If Redis or the
database is unreachable, the filter answers "maybe" and logs; nothing fails. To use another implementation, register a
`BloomFilter` bean named `tskUsernameBloomFilter`.

## Which paths need a login

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.security.enabled` | `true` | Turns the library's security chain on. |
| `tsk.auth.security.public-paths` | empty | Extra public paths under the library's own chain. Checked at startup; unsafe entries stop the app. |
| `tsk.auth.security.require-verified-email` | `false` | `true` refuses users whose email is not verified (`403 EMAIL_NOT_VERIFIED`). Needs working verification email. |
| `tsk.auth.security.verified-email-exempt-paths` | empty | Paths an unverified user may still use when the above is on. |

Remember: this chain only covers the library's own paths. Your endpoints use your own chain
([Quick start](02-quick-start.md), step 5).

## Login methods and second factors

| Property | Default | Needs module |
|---|---|---|
| `tsk.auth.providers.credential.enabled` | `true` | `auth-provider-credential` |
| `tsk.auth.providers.credential.allow-email-login` / `allow-username-login` / `allow-pin-login` | all `true` | same |
| `tsk.auth.providers.mfa.totp.enabled` / `.issuer` | `true` / `"TSK Auth"` | `auth-provider-totp` |
| `tsk.auth.providers.mfa.webauthn.enabled` | `false` | `auth-provider-webauthn` |
| `tsk.auth.providers.mfa.webauthn.rp-id` | none (**required** when enabled) | your domain, for example `example.com` |
| `tsk.auth.providers.mfa.webauthn.rp-name` | `"TSK Auth"` | name shown by the browser |
| `tsk.auth.providers.mfa.webauthn.origins` | empty (**required**) | the exact origins your frontend runs on; a key only works there |
| `tsk.auth.providers.mfa.webauthn.require-user-verification` | `false` | `true` forces PIN or biometrics on the key |
| `tsk.auth.providers.mfa.webauthn.passkey-login.enabled` | `false` | `true` lets a person sign in with a passkey alone (`POST /sessions/passkeys`); new keys are registered as discoverable with user verification |
| `tsk.auth.providers.mfa.sms.enabled` | `false` | `auth-provider-sms` |
| `tsk.auth.providers.mfa.sms.code-length` / `code-expiry-minutes` / `max-attempts` / `resend-cooldown-seconds` | `6` / `5` / `5` / `30` | same |
| `tsk.auth.providers.mfa.email.*` | see class `MfaEmailProperties` | `auth-mailer` |

**SMS sends nothing until you register a sender.** The module ships a `LoggingSmsSender`: it delivers nothing, and it writes the
message (with the code) to the log **only** in a `dev` or `local` Spring profile or with
`tsk.auth.providers.mfa.sms.log-codes=true`; anywhere else it withholds the message and logs an error, so login codes do not
end up in log files. To send real texts,
register a bean that implements `dev.tsk.auth.core.port.SmsSender` (`void send(String phoneNumber, String message)`).

## Password hashing

Every password and PIN is hashed and checked with one `PasswordEncoder` bean.

| Property | Default | Notes |
|---|---|---|
| `tsk.auth.password.algorithm` | `bcrypt` | `bcrypt` or `argon2` (Argon2id). `argon2` needs `org.bouncycastle:bcprov-jdk18on` on your classpath |
| `tsk.auth.password.bcrypt-strength` | `12` | 4 to 31; each step doubles the work |
| `tsk.auth.password.argon2.memory-kib` / `iterations` / `parallelism` | `19456` / `2` / `1` | OWASP minimum |
| `tsk.auth.password.argon2.salt-length` / `hash-length` | `16` / `32` | bytes |

**Changing these never locks anyone out.** The settings decide how new hashes are written; a stored hash is
checked by its own format (`$2a$`/`$2b$`/`$2y$` BCrypt at any cost, `$argon2...`, or Spring's `{id}` prefix), so
existing BCrypt-12 hashes keep verifying. Hashes move to the new setting when the password or PIN is next set.

**Your own `PasswordEncoder` bean replaces tsk-auth's.** It must still verify the unprefixed BCrypt hashes you have
stored. A plain `DelegatingPasswordEncoder` does not, unless you call `setDefaultPasswordEncoderForMatches(new BCryptPasswordEncoder())`.

The 72-byte password limit stays in place with either algorithm, so a password accepted today stays valid if you switch back to BCrypt.

## Social login

One entry per provider under the root key `idp` (not under `tsk.auth`), or just environment variables:

```yaml
idp:
  google:                            # built in: only id and secret
    client-id: ${IDP_GOOGLE_CLIENT_ID}
    client-secret: ${IDP_GOOGLE_CLIENT_SECRET}
  microsoft:                         # any OpenID Connect provider also needs its discovery URL
    client-id: ${IDP_MICROSOFT_CLIENT_ID}
    client-secret: ${IDP_MICROSOFT_CLIENT_SECRET}
    discovery-url: https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration
    display-name: Microsoft
```

Environment-only form: `IDP_<ID>_CLIENT_ID`, `IDP_<ID>_CLIENT_SECRET`, and for non-built-in providers
`IDP_<ID>_DISCOVERY_URL`.

**You need three dependencies together:** `auth-provider-oauth2` (the login flow), **`auth-provider-oidc`** (reads
`idp.*` and registers every provider, Google included, not only generic OpenID Connect) and
`spring-boot-starter-oauth2-client`. Without **`auth-provider-oidc`** no provider is ever registered, whatever you put in
`idp.*`: the app starts and logs `Social login is NOT enabled: no ClientRegistrationRepository exists`. (Older versions
refused to start in that situation: `Method tskAuthSecurityFilterChain ... required a bean of type
'ClientRegistrationRepository'`.) With all three and no credentials, the app starts and `GET /v1/auth/providers`
returns an empty `providers` list.

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.api-gateway-url` | none | The public base URL of your API as the browser sees it (the gateway, if you have one). The provider redirects the browser to `<url>/login/oauth2/code/<id>`; register exactly that in the provider's console. |
| `tsk.auth.providers.oauth2.redirect-base-url` | `http://localhost:4200` | Where the browser lands in your frontend after login. |

## Email

Email is optional. Without it, recovery and verification answer `503` and everything else works.

**`tsk.email.provider: NONE` (the default) switches the verification features off, and drops every email.** With `NONE`
the verification endpoints answer `503 "Email verification is not configured"`, and a password-recovery request answers
`202` but nothing is sent. Any other value turns them on. With a real provider the mailer also requires an unsubscribe
setting for non-critical emails: set `tsk.auth.email.unsubscribe.page-url` (your frontend page that POSTs the token to
`/v1/auth/notifications/optouts`) or `tsk.auth.email.unsubscribe.enabled: false`, or the app stops at startup.

To deliver mail some other way (or to capture it in a demo or a test), register your own `EmailSender` bean; it replaces
the SMTP transport. The sample does exactly that ([`CapturingEmailSender`](../../sample/backend/src/main/java/dev/tsk/sample/dev/CapturingEmailSender.java)).

```yaml
tsk:
  email:
    provider: SMTP                  # NONE (default: nothing is sent, features off) or SMTP
    from-address: no-reply@example.com
    from-name: My App
spring:
  mail:                             # the standard Spring Boot mail settings
    host: smtp.example.com
    port: 587
    username: ...
    password: ...
```

Add `auth-mailer` (which brings `tsk-email`). Useful settings:

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.email-verification.required` | `SOFT` | `OFF`, `SOFT` (verify, but do not block) or `HARD`. |
| `tsk.auth.email-verification.mode` | `BOTH` | `LINK`, `CODE` or `BOTH`. |
| `tsk.auth.email-verification.url-base` | none | Your frontend's base URL, used in the emailed link. |
| `tsk.auth.email-verification.link-path` | `/auth/verify-email` | Frontend page that receives the token. |
| `tsk.auth.email-verification.link-expiry-minutes` / `code-expiry-minutes` | `1440` / `10` | Validity. |
| `tsk.auth.email-verification.max-code-attempts` / `resend-cooldown-seconds` | `5` / `60` | Abuse limits. |
| `tsk.auth.forgot-password.reset-url-base` | `http://localhost:4200` | Frontend base URL for the reset link. |
| `tsk.auth.forgot-password.token-expiry-minutes` | `15` | Reset link validity. |
| `tsk.auth.email.invitation.enabled` / `expiry-hours` | `true` / `72` | Account invitations. |

Email templates can be edited at runtime through an admin endpoint; see the `tsk-email` README.

## Rate limits

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.rate-limit.providers.requests` / `.window` | `120` / `1m` | Per client, for `GET /providers`. `0` or less switches it off. |
| `tsk.auth.rate-limit.username-check.*` | see `AuthProperties.RateLimit.UsernameCheck` | Per client, for the username availability check. |
| `tsk.auth.rate-limit.login-start.requests` / `.window` | `60` / `1m` | Per client, for `POST /sessions` (starting a login). `0` or less switches it off. |

Failed-login lockout is separate and always on. Read what is and is not limited in
[Security and coverage](08-security-and-coverage.md#rate-limiting).

## Ids and other options

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.ids.time-key` | built-in | Only hides the creation time inside ids; protects nothing. |
| `tsk.auth.user.*` | see [Custom user fields](07-custom-user.md) | |
| API keys and client credentials | off | Module `auth-provider-m2m`. The switches (`api-keys-enabled`, `client-credentials-enabled`, `max-api-keys-per-user`, `allowed-scopes`) are in `AuthProperties`; check the exact prefix there. |
| `tsk.auth.kafka.*` | off | Publish auth events to Kafka, the default broker. See [Event streaming](12-event-streaming.md). |
| `tsk.auth.redis.events.*` | off | Publish auth events to a Redis Stream or Pub/Sub channel instead. |
| `tsk.auth.rabbitmq.*` | off | Publish auth events to RabbitMQ instead. |
| `tsk.auth.subscription.*` | off | Plans, features, quotas and renewals. See [Subscriptions](13-subscriptions.md). |

## Example: a production-shaped `application.yml`

```yaml
spring:
  datasource:
    url: ${DB_URL}
    username: ${DB_USER}
    password: ${DB_PASSWORD}
  jpa:
    hibernate:
      ddl-auto: none

tsk:
  auth:
    jwt:
      master-secret: ${TSK_MASTER_SECRET}
      access-expiry-ms: 600000
    bootstrap:
      owner:
        email: ${OWNER_EMAIL}
        password: ${OWNER_PASSWORD}
    cookie:
      secure: true
      same-site: Lax
      session-id-path: /
    cors:
      allowed-origins:
        - https://app.example.com
    client-ip:
      trust-proxy: true
      trusted-proxy-cidrs:
        - 10.0.0.0/8
    providers:
      credential:
        enabled: true
      mfa:
        totp:
          issuer: "My App"
```
