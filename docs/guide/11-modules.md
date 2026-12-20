# 11. Modules

Each module is its own Maven artifact, `store.kulkarni.tsk:<module>:2.0.0`. Add the starter, one storage adapter and at
least one login method; everything else is optional.

## Always

| Module | What it does | Settings |
|---|---|---|
| `auth-spring-boot-starter` | The one dependency to add. Pulls in the wiring below. | |
| `auth-autoconfigure` | Spring wiring: the `/v1/auth` endpoints, the library's security chain, `JwtAuthFilter`, the login orchestrator, lockout, rate limits, password policy. | `tsk.auth.*` |
| `auth-spring` | The `@Authorize` aspect and the scan for `@AuthResource` classes. | `tsk.auth.resource.*` |
| `auth-core` | Ports (interfaces), models, the policy engine, id generation. No framework dependencies. | |
| `auth-token` | RS256 access tokens, signing-key rotation, the public key set. | `tsk.auth.jwt.*` |

## Storage (pick one)

| Module | What it does | Settings |
|---|---|---|
| `auth-adapter-jpa` | Stores everything in a SQL database. Creates its own tables with Flyway. | `spring.datasource.*`, `tsk.auth.jpa.schema.*` |
| `auth-adapter-mongo` | The same ports on MongoDB. | `tsk.auth.adapter.mongo.*` |

## Login methods and second factors

| Module | What it does | Settings |
|---|---|---|
| `auth-provider-credential` | Email or username with a password, and PIN login. | `tsk.auth.providers.credential.*` |
| `auth-provider-totp` | Authenticator-app codes (Google Authenticator, Authy). | `tsk.auth.providers.mfa.totp.*` |
| `auth-provider-webauthn` | Security keys and passkeys, as a second factor or passkey login. | `tsk.auth.providers.mfa.webauthn.*` |
| `auth-provider-sms` | SMS codes. You provide the `SmsSender` for your SMS service. | `tsk.auth.providers.mfa.sms.*` |
| `auth-provider-oauth2` | Social login: Google, GitHub, Facebook, Cognito. | `tsk.auth.providers.oauth2.*` |
| `auth-provider-oidc` | Any OpenID Connect provider, found by discovery. | `tsk.auth.providers.oidc.*` |
| `auth-provider-m2m` | API keys and OAuth2 client credentials for machines. | `tsk.auth.providers.m2m.*` |

## Optional

| Module | What it does | Settings |
|---|---|---|
| `auth-mailer` | Email verification, recovery, invitations, email codes as a second factor, editable templates. | `tsk.auth.email.*`, `tsk.auth.email-verification.*` |
| `tsk-email` | A standalone email library (SMTP chains with daily limits, templates). `auth-mailer` uses it; other apps can too. | see [`tsk-email/README.md`](../../tsk-email/README.md) |
| `tsk-payments` | In-app payments (plans, credits, one-time items), off by default. Live provider calls are not tested yet. | `tsk.payments.*` |
| `tsk-payments-razorpay` | Razorpay provider for `tsk-payments`. | `tsk.payments.razorpay.*` |
| `tsk-payments-stripe` | Stripe provider for `tsk-payments`. | `tsk.payments.stripe.*` |
| `auth-audit` | Audit trail of who did what, to which thing, when; `@Audited`; an auditor role and export. | `tsk.auth.audit.*` |
| `auth-cache` | Redis caches for relationships and role permissions. | `tsk.auth.cache.*` |
| `auth-gateway` | A Spring Cloud Gateway filter that checks tokens at the edge. | `tsk.auth.gateway.*` |
| `auth-downstream` | Security for services behind the gateway. | |
| `auth-events` | The broker-neutral event interfaces the three broker modules share. Comes with them. | |
| `auth-kafka-producer` | Kafka, the default broker: publishes auth events and reads them back. | `tsk.auth.kafka.*` |
| `auth-redis-events` | Redis Streams or Pub/Sub as the broker, to try events without Kafka. | `tsk.auth.redis.events.*` |
| `auth-rabbitmq-events` | RabbitMQ as the broker. | `tsk.auth.rabbitmq.*` |
| `auth-notifications` | Stores auth events as notifications (from any broker, or straight to the database) and serves the endpoints. | `tsk.auth.notifications.*` |
| `auth-subscription` | Plans in the database, features, quotas, trials, plan changes and gateway renewals. See [Subscriptions](13-subscriptions.md). | `tsk.auth.subscription.*` |

## Picking modules

| You want | Add |
|---|---|
| Password login in one app on a SQL database | starter, `auth-adapter-jpa`, `auth-provider-credential` |
| The same on MongoDB | starter, `auth-adapter-mongo`, `auth-provider-credential` |
| Authenticator apps and passkeys | `auth-provider-totp`, `auth-provider-webauthn` |
| Forgot password and email verification | `auth-mailer` |
| Google or GitHub login | `auth-provider-oauth2` |
| Several instances | `auth-cache` and Redis, so lockout and rate limits are shared |
| A gateway with services behind it | `auth-gateway` on the gateway, `auth-downstream` on each service |
