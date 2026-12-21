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

> **You need a data source.** tsk-auth stores users, sessions and tokens in your application's database: a SQL
> database through `auth-adapter-jpa`, or a MongoDB-compatible document database through `auth-adapter-mongo`. You can
> also plug in your own store by implementing its interfaces. Without one, the application doesn't start (from 2.0.1
> on, it stops with a message that says what to add). See [Setup notes and known issues](#setup-notes-and-known-issues).
>
> Tested with PostgreSQL 17, MySQL 8.4, H2 and MongoDB 7, and with FerretDB 1.24 in the Mongo adapter's basic mode.

Releases are on Maven Central under the group ID `store.kulkarni.tsk`, so no local build is needed. Add the modules
you need:

```xml
<!-- the one dependency that wires everything -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-spring-boot-starter</artifactId>
  <version>2.0.1</version>
</dependency>
<!-- where users and sessions are stored: a SQL database (use auth-adapter-mongo for a document database) -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-adapter-jpa</artifactId>
  <version>2.0.1</version>
</dependency>
<!-- password and PIN login -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-provider-credential</artifactId>
  <version>2.0.1</version>
</dependency>
```

The JPA adapter brings Spring Data JPA and Flyway with it; you add your database's JDBC driver and its URL. You also
need your own security chain for your own endpoints. Read [Setup notes and known issues](#setup-notes-and-known-issues)
before your first run.

## Setup notes and known issues

Found by importing the released artifacts from Maven Central into new Spring Boot applications.

**Fixed in 2.0.1** (use 2.0.1 or later):

| On 2.0.0 | Cause | Workaround on 2.0.0 |
|---|---|---|
| Startup fails with `NoClassDefFoundError: org/aspectj/lang/annotation/Pointcut` | The starter did not bring AspectJ, which `@Authorize` needs | Add `spring-boot-starter-aspectj` |
| With the JPA adapter but no `spring-boot-starter-data-jpa`, startup fails with "required a bean of type `SigningKeyStore`" | The adapter switched itself off without JPA | Add `spring-boot-starter-data-jpa` |
| With the JPA adapter but no Flyway, startup fails with `relation "auth_signing_keys" does not exist` | The auth tables are created by Flyway, which was optional | Add `flyway-core` and `flyway-database-postgresql` |
| With the Mongo adapter but no Spring Data MongoDB, the same `SigningKeyStore` failure | Same as the JPA case | Add `spring-boot-starter-data-mongodb` |
| The JPA adapter's tables could only be created on PostgreSQL | The migrations used PostgreSQL-only types | Use PostgreSQL |
| The Mongo adapter failed on MongoDB-compatible databases without collations, partial or TTL indexes | It used those index options unconditionally | Use MongoDB |
| The missing-owner error names `OWNER_EMAIL` / `OWNER_PASSWORD`, which nothing reads | Wrong text in the message | Use `TSK_AUTH_BOOTSTRAP_OWNER_EMAIL` / `TSK_AUTH_BOOTSTRAP_OWNER_PASSWORD`, or `${OWNER_EMAIL}` in your YAML |

Still on 2.0.0? [Setting up tsk-auth 2.0.0](docs/workarounds-2.0.0.md) lists every dependency and setting to add,
with Maven and Gradle lines.

**What every application still needs** (by design, in every version):

- **A storage adapter and its database.** `auth-adapter-jpa` for a SQL database or `auth-adapter-mongo` for a
  MongoDB-compatible one, or your own stores. The adapter brings its own Spring Data and Flyway dependencies; you add
  only your database's driver (for example `org.postgresql:postgresql` or `com.mysql:mysql-connector-j`) and its URL.
  Startup stops with a plain message when the adapter, the database URL or the driver is missing. The Mongo check can
  be switched off with `tsk.auth.storage.settings-check.enabled=false`, or replaced with your own
  `TskStorageSettingsCheck` bean.
- **SQL databases.** The JPA adapter's migrations are one set of standard SQL. The few column types that differ
  between databases are chosen from the database it connects to (PostgreSQL, MySQL or MariaDB, H2, and standard SQL
  for the rest). Override any of them with `tsk.auth.jpa.schema.placeholders.<name>` (`tsk_timestamp`, `tsk_text`,
  `tsk_now`, `tsk_lower_open`, `tsk_lower_close`), or declare your own `TskSqlSchemaPlaceholders` bean. Flyway support
  for PostgreSQL, MySQL and H2 comes with the adapter; for another database add its Flyway module
  (`flyway-database-<name>`).
- **MongoDB-compatible databases** without collations, partial indexes or TTL indexes (for example FerretDB): set
  `tsk.auth.adapter.mongo.compatibility: basic`. Lookups still ignore letter case, but the unique indexes on email and
  username compare it exactly, and the store removes expired state itself instead of a TTL index.
- **`tsk.auth.jwt.master-secret`**: a stable base64 key (`openssl rand -base64 32`). It encrypts the signing keys.
- **`tsk.auth.bootstrap.owner.email` and `.password`**: the first administrator. Without them the application
  stops right after "Started ..." with an `OwnerBootstrap` error.
- **Your own security chain.** The library's chain covers only its own paths (`/v1/auth/**`, `/.well-known/**`, the
  OAuth paths). Until you add yours (see the [guide](TSK_AUTH_GUIDE.md#1-quick-start)), your own endpoints are
  **not protected**.
- **Placeholder email domains** (`example.com`, `*.test`) are refused at sign-up unless you set
  `tsk.auth.registration.allow-reserved-email-domains: true`.

**Harmless startup messages:** Spring Boot logs a generated security password (its default user, which tsk-auth does
not use), and tsk-auth warns that refresh-token reuse detection is in memory and that audit retention is off. Each
warning names the setting that changes it.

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
