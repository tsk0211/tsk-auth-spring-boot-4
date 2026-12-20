# tsk-auth

> **Note:** tsk-auth is a personal project by Tushar Kulkarni, built to explore how authentication and authorization systems work. It's a learning and experimentation project, and isn't recommended for production use.

An authentication and authorization library for Spring Boot. Add a starter, a storage adapter and the login methods
you need, set a few `tsk.auth.*` properties, and your application gets sign-up, login, sessions, second factors,
social login, account recovery and a permission engine, without running a separate auth server.

> **This repository:** `tsk-auth-spring-boot-4`, the **2.x** line on **Spring Boot 4.2** (built and tested on 4.2.0).
> The Spring Boot 3.5 (1.x) line is in [tsk-auth-spring-boot-3](https://github.com/tsk0211/tsk-auth-spring-boot-3).

## What you get

- **Sign-up and login** with email and password or PIN, sessions with short-lived access tokens (RS256) and a
  rotating refresh token in an HttpOnly cookie, CSRF protection on refresh.
- **Second factors:** authenticator apps (TOTP), security keys and passkeys (WebAuthn), SMS and email codes,
  shared backup codes.
- **Social and enterprise login:** Google, GitHub, Facebook, Cognito and any OpenID Connect provider.
- **Machine access:** API keys and OAuth2 client credentials.
- **Account safety:** recovery, email verification, invitations, failed-login lockout, a password policy, rate limits.
- **Authorization:** `@Authorize` on your methods, backed by a policy engine with roles, per-resource grants,
  resource hierarchies and optional attribute conditions. No match means deny.
- **Optional pieces:** audit trail, Redis caching, auth events to Kafka (the default), Redis Streams, Redis Pub/Sub or
  RabbitMQ ([event streaming](docs/guide/12-event-streaming.md)), notifications, subscription plans, a Spring Cloud
  Gateway filter, and a standalone email library (`tsk-email`).
- **Payments (new):** `tsk-payments` with Razorpay and Stripe, for plans, credits or one-time items. Live Razorpay
  and Stripe calls have not been tested yet; the tests use a fake provider.

Every built-in piece sits behind an interface, so your application can replace any of it by declaring its own bean.

## Add it

Releases go to Maven Central under the group ID `store.kulkarni.tsk`. Until the first release is there, build it into your
local Maven cache:

```bash
git clone https://github.com/tsk0211/tsk-auth-spring-boot-4.git
cd tsk-auth-spring-boot-4
mvn clean install -DskipTests
```

Then add the modules you need:

```xml
<!-- the one dependency that wires everything -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-spring-boot-starter</artifactId>
  <version>2.0.0</version>
</dependency>
<!-- where users and sessions are stored (use auth-adapter-mongo for MongoDB) -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-adapter-jpa</artifactId>
  <version>2.0.0</version>
</dependency>
<!-- password and PIN login -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-provider-credential</artifactId>
  <version>2.0.0</version>
</dependency>
```

You also need `spring-boot-starter-data-jpa`, `flyway-core`, `flyway-database-postgresql` and the PostgreSQL driver
for the JPA adapter, plus your own security chain for your own endpoints.

**Next: the [tsk-auth guide](TSK_AUTH_GUIDE.md).** It opens with a working quick start, then shows how to
authenticate, how to authorize with the annotations, and how to set up `application.yml`.

## Documentation

| Read | For |
|---|---|
| [tsk-auth guide](TSK_AUTH_GUIDE.md) | Start here: quick start, authentication, authorization and annotations, YAML setup |
| [Architecture](docs/guide/10-architecture.md) | How it is built and why it is built that way |
| [Modules](docs/guide/11-modules.md) | Every module: what it does and when to add it |
| [Configuration](docs/guide/03-configuration.md) | Every setting that matters, with defaults |
| [Security and coverage](docs/guide/08-security-and-coverage.md) | What is covered, what is not, and a pre-launch checklist |
| [All guide pages](docs/guide/README.md) | The full list |

## Compatibility

| tsk-auth | Spring Boot | Spring Cloud (only for `auth-gateway`) | Java | Repository |
|---|---|---|---|---|
| 2.x | 4.2.x | 2026.0.x | 21+ | [tsk-auth-spring-boot-4](https://github.com/tsk0211/tsk-auth-spring-boot-4) |
| 1.x | 3.5.x | 2025.0.x | 21+ | [tsk-auth-spring-boot-3](https://github.com/tsk0211/tsk-auth-spring-boot-3) |

Spring Boot 3.5 is the last 3.x line, so 1.x stays on it and gets fixes. New work goes to 2.x.

## Build and test

```bash
mvn clean install -DskipTests      # install every module into ~/.m2
mvn verify                         # build and run every test
```

The store tests use real databases when these variables are set (CI sets all of them with service containers, see
[`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Variable | Used by | Without it |
|---|---|---|
| `TSK_TEST_MONGO_URI` (database name must contain `test`) | `auth-adapter-mongo` | an embedded Mongo is downloaded |
| `TSK_TEST_POSTGRES_URL`, `TSK_TEST_POSTGRES_USER`, `TSK_TEST_POSTGRES_PASSWORD` | `PostgresMigrationsTest` | that test is skipped |
| `TSK_TEST_REDIS_HOST` | Redis tests | tries `localhost:6379`, skips if absent |

## Working examples

- **[`sample/`](sample/README.md)**: the sample app, a running and tested application built on the library, with a
  gateway, a service behind it, a web console and black-box tests. Walkthrough:
  [the sample app, step by step](docs/guide/09-sample-walkthrough.md).
- **Live demo:** [JavaAIChatBot](https://kulkarni.store) runs on tsk-auth. The server is started on request from that page.

## Quality

The latest SonarQube result (quality gate, issues, coverage per module) is in
[docs/reports/sonarqube-report.md](docs/reports/sonarqube-report.md). Release notes are in
[docs/CHANGELOG.md](docs/CHANGELOG.md).

## Licence

[Apache License 2.0](LICENSE.md). Copyright 2026 Tushar Shriram Kulkarni ([GitHub](https://github.com/tsk0211));
see [NOTICE](NOTICE).
