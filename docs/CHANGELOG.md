# Changelog

This branch carries the **2.x** line (Spring Boot 4.2). The 1.x line has the same features on
Spring Boot 3.5.

## 2.0.1 (2026-12-20)

### Fixed
- A new application failed to start with `NoClassDefFoundError: org/aspectj/lang/annotation/Pointcut`: the starter
  now brings AspectJ (`aspectjweaver`), so no extra dependency is needed.
- `auth-adapter-jpa` now brings Spring Data JPA, Flyway and its PostgreSQL support, and `auth-adapter-mongo` brings
  Spring Data MongoDB. Before, a missing one switched the adapter off and startup failed with an unclear error.
- The missing-owner startup error now names the environment variables that work
  (`TSK_AUTH_BOOTSTRAP_OWNER_EMAIL`, `TSK_AUTH_BOOTSTRAP_OWNER_PASSWORD`).
- Clear startup errors for storage setup: no storage adapter, the JPA adapter without `spring.datasource.url` or
  a driver, a database Flyway has no module for, a MongoDB-compatible database that needs the basic mode, and the
  Mongo adapter without a connection URI each stop startup with a message that says what to add
  (`TskStorageFailureAnalyzer`, `TskMongoSettingsCheck`; switch the Mongo check off with
  `tsk.auth.storage.settings-check.enabled=false`).
- `auth-adapter-jpa` works on any SQL database: the migrations are one set of standard SQL, and the few column types
  that differ are filled in per database (`TskSqlSchemaPlaceholders`, `tsk.auth.jpa.schema.placeholders.*`). Tested on
  PostgreSQL, MySQL and H2. The adapter also brings Flyway's MySQL support.
- `auth-adapter-mongo` works on MongoDB-compatible databases without collations, partial or TTL indexes with
  `tsk.auth.adapter.mongo.compatibility: basic` (`TskMongoCompatibility`). Tested on MongoDB 7 and FerretDB 1.24.

### Changed
- Renamed columns that are reserved words in some databases: `auth_state.key`/`value` are now
  `state_key`/`state_value`, and `auth_notifications.read` is now `is_read`. The migrations were rewritten, so a
  database created by 2.0.0 should be recreated.
- README and guide: setup notes and known issues, and the quick start installs from Maven Central.

## 2.0.0 (2026-12-20)

### Changed
- Maven coordinates: every module, `tsk-email` and `tsk-payments` included, is now published under the group ID
  `store.kulkarni.tsk` (it was `dev.tsk.auth`, `dev.tsk.email` and `dev.tsk.payments`). Artifact IDs and Java packages are
  unchanged.
- One parent pom for every module: versions, plugin versions and project details are set once in the root
  `pom.xml`. The version lives in its `revision` property.

### Added
- Event streaming behind shared interfaces (`auth-events`): Kafka stays the default, and Redis Streams, Redis
  Pub/Sub (`auth-redis-events`) and RabbitMQ (`auth-rabbitmq-events`) work the same way. Notifications read events
  from whichever broker is on.
- `tsk-payments` with Razorpay and Stripe providers, and subscription plans stored in the database. Live
  Razorpay and Stripe calls have not been tested yet.
- Subscriptions ([guide](guide/13-subscriptions.md)): plans live only in the database, managed by anyone with
  `plan:write`, with an audit trail and a notice to every plan admin on each change. Features (`@RequiresFeature`),
  usage quotas, one free trial, upgrade and downgrade, cancel, and a free plan that always exists. Renewals are run by
  Stripe Subscriptions or Razorpay Subscriptions; a daily job asks a user who has not paid to pay again, then moves
  them to the free plan.
- Second factors as their own resource (`/accounts/{id}/factors`) with shared backup codes; TOTP, WebAuthn, SMS
  and email codes.
- Passkey login, account unlock by emailed code, invitations, email verification and editable mail templates.
- MongoDB adapter for every port, alongside the JPA adapter.
- Custom user fields from your own user class, with `@Sensitive`, sensitive and read-only field settings.
- `@GeneratedId` and pluggable id generation.
- Audit trail with `@Audited`, an auditor role and export.
- `GET /providers`: the sign-in methods a login page can offer.
- `tsk-email`: chains of SMTP accounts with daily limits.
- Password policy (`@StrongPassword`) for sign-up, change and reset.
- Lockout per address (5 failures, 15 minutes) and per account (10 failures in an hour), both configurable.
- A durable outbox for auth emails when MongoDB is present.
- Rate limits on login starts and password resets.
- CI with real MongoDB, PostgreSQL and Redis.
- the sample app ([`sample/`](../sample/README.md)): a running, tested application on the library.

### Changed
- `auth-subscription` no longer reads plans from a file: `config-uri`, `cache-hours`, `plans-source`,
  `import-on-startup` and the `NO_PLAN` status are gone. A user without a paid plan is on the free plan.
- `KafkaAuthEvent` is now `TskAuthEventMessage` (same JSON), `KafkaNotificationListener` is split into
  `TskKafkaAuthEventListener` (in `auth-kafka-producer`) and `TskNotificationEventHandler`, and the Kafka consumer
  group is `tsk.auth.kafka.consumer.group-id`.
- REST paths are nouns under `/v1/auth` (`/accounts`, `/sessions`, `/recoveries`, `/verifications`).
- Refresh cookie is `_rf`, with a separate `_sid` session-id cookie.
- Built-in implementations use the `Tsk` prefix instead of `Default`; every class is under 300 lines.
- Breaking: `@PasswordLength` is replaced by `@StrongPassword`.

### Fixed
- Two migrations shared version V17 (`auth-adapter-jpa` and `auth-audit`); the JPA one is now V21.
- Kafka, notifications and subscription now take effect instead of the core's fallbacks.
- Password-reset enumeration through response timing; CORS that failed open; insecure sample defaults.
- SonarQube: quality gate passed with 0 bugs, vulnerabilities, hotspots and code smells
  ([report](reports/sonarqube-report.md)).

## 1.0.0 (11 Jul 2026)

First tagged build, published to GitHub Packages.
