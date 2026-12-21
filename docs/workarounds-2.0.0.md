# Setting up tsk-auth 2.0.0

tsk-auth 2.0.0 on Maven Central needs a few dependencies and settings that the starter should bring or check by itself.
2.0.1 fixes this, and this page covers 2.0.0 until then. Every step below was checked by starting a new Spring Boot 4
application on the published 2.0.0 artifacts and running sign-up, login, a protected call and a token refresh.

## 1. Dependencies

Add these next to `auth-spring-boot-starter`. The first block is for every application; then add the block for your
storage adapter.

### Every application

Without AspectJ the application fails at startup with `NoClassDefFoundError: org/aspectj/lang/annotation/Pointcut`.

Maven:

```xml
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-aspectj</artifactId>
</dependency>
```

Gradle:

```groovy
implementation 'org.springframework.boot:spring-boot-starter-aspectj'
```

### With the JPA adapter (`auth-adapter-jpa`)

Without Spring Data JPA the adapter switches itself off and startup fails with "required a bean of type
`SigningKeyStore`". Without Flyway the tables are never created and startup fails with
`relation "auth_signing_keys" does not exist`.

In 2.0.0, the adapter's table scripts are written for PostgreSQL, so use PostgreSQL with this version. Scripts that run on
any SQL database (tested on PostgreSQL, MySQL and H2) come in 2.0.1.

Maven:

```xml
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-data-jpa</artifactId>
</dependency>
<dependency>
  <groupId>org.flywaydb</groupId>
  <artifactId>flyway-core</artifactId>
</dependency>
<dependency>
  <groupId>org.flywaydb</groupId>
  <artifactId>flyway-database-postgresql</artifactId>
</dependency>
<dependency>
  <groupId>org.postgresql</groupId>
  <artifactId>postgresql</artifactId>
  <scope>runtime</scope>
</dependency>
```

Gradle:

```groovy
implementation 'org.springframework.boot:spring-boot-starter-data-jpa'
implementation 'org.flywaydb:flyway-core'
implementation 'org.flywaydb:flyway-database-postgresql'
runtimeOnly 'org.postgresql:postgresql'
```

### With the Mongo adapter (`auth-adapter-mongo`)

Without Spring Data MongoDB the adapter switches itself off and startup fails with "required a bean of type
`SigningKeyStore`". In 2.0.0 the adapter needs MongoDB itself; support for other MongoDB-compatible databases comes in
2.0.1.

Maven:

```xml
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-data-mongodb</artifactId>
</dependency>
```

Gradle:

```groovy
implementation 'org.springframework.boot:spring-boot-starter-data-mongodb'
```

## 2. Settings

A minimal `application.yml` for the JPA adapter:

```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/myapp
    username: myapp
    password: ${DB_PASSWORD}
  jpa:
    hibernate:
      ddl-auto: none        # Flyway creates the tsk-auth tables

tsk:
  auth:
    jwt:
      master-secret: ${TSK_MASTER_SECRET}   # openssl rand -base64 32; keep it the same across restarts
```

For the Mongo adapter, use this `spring` block instead. Set the URI yourself: in 2.0.0, a missing URI quietly points
the application at `localhost:27017`.

```yaml
spring:
  mongodb:
    uri: mongodb://localhost:27017/myapp
```

The first administrator is created at startup and is required. Without it, the application stops right after
"Started ..." with an `OwnerBootstrap` error. That error names `OWNER_EMAIL` and `OWNER_PASSWORD`, but nothing reads
those variables in 2.0.0. Use these instead:

```bash
export TSK_MASTER_SECRET=$(openssl rand -base64 32)
export TSK_AUTH_BOOTSTRAP_OWNER_EMAIL=owner@mydomain.com
export TSK_AUTH_BOOTSTRAP_OWNER_PASSWORD='a-long-password'
```

They are the environment form of `tsk.auth.bootstrap.owner.email` and `tsk.auth.bootstrap.owner.password`, which you
can also set in `application.yml`.

## 3. Your own endpoints

tsk-auth's security chain covers only its own paths (`/v1/auth/**`, `/.well-known/**` and the OAuth paths). Your own
endpoints are not protected until you add a chain of your own with `JwtAuthFilter`, as shown in the
[guide's quick start](../TSK_AUTH_GUIDE.md#1-quick-start).

## Also worth knowing

- Sign-up refuses placeholder email domains such as `example.com` and `*.test`. Set
  `tsk.auth.registration.allow-reserved-email-domains: true` to test with them.
- For local testing over plain HTTP, set `tsk.auth.cookie.secure: false` so the refresh cookie is sent.
- At startup Spring Boot logs a generated security password for its default user. tsk-auth does not use that user.

