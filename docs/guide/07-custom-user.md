# 7. Extending the user with your own fields

Your users usually have more than an email and a password: a display name, a birth date, a plan. You add them as
ordinary fields on **your own user class**. You write **no controller, no mapper and no request class**: the
library's sign-up, profile, update and admin endpoints read and write your fields by themselves.

This chapter follows a real, tested example: [`SampleUser`](../../sample/backend/src/main/java/dev/tsk/sample/user/SampleUser.java)
in the sample, checked by [`CustomUserIT`](../../sample/it/src/test/java/dev/tsk/sample/it/CustomUserIT.java).

## The five steps

### 1. Write the class

```java
@Entity
@Table(name = "sample_users")
public class SampleUser extends JpaBaseUser {          // MongoDB: extends BaseUser and use @Document

    public enum Plan { FREE, PRO }

    @NotBlank @Size(min = 2, max = 60)                  // Bean Validation goes on the FIELD
    private String displayName;

    private LocalDate birthDate;

    private Plan plan = Plan.FREE;

    @Size(max = 40)
    private String companyId;                           // a read-only field (setting below)

    @Min(0) @Max(1000)
    @Sensitive                                          // never returned, never accepted
    private int internalScore;

    public SampleUser() { }                             // required by JPA

    @Column(name = "display_name", length = 60)         // JPA annotations go on the GETTER (see the rule below)
    public String getDisplayName() { return displayName; }
    public void setDisplayName(String v) { this.displayName = v; }

    @Enumerated(EnumType.STRING)
    @Column(name = "plan", nullable = false, length = 20)
    public Plan getPlan() { return plan; }
    public void setPlan(Plan v) { this.plan = v; }

    // ... the other getters and setters
}
```

**Rule: JPA annotations go on the getters.** `JpaBaseUser` puts `@Id` on a getter, so Hibernate uses property access
for the whole class and ignores `@Column`, `@Enumerated` and similar annotations placed on fields. Bean Validation
annotations are checked by the validator on the fields themselves, so they stay on the fields.

### 2. Create the table yourself

The library does not create your user table. It needs every column `JpaBaseUser` maps **plus** one per field you add
([`V1__sample_users.sql`](../../sample/backend/src/main/resources/db/sample/migration/V1__sample_users.sql)):

```sql
CREATE TABLE sample_users (
    id VARCHAR(100) PRIMARY KEY, email VARCHAR(320) NOT NULL, username VARCHAR(100), name VARCHAR(200),
    avatar TEXT, phone_number VARCHAR(30), status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    email_verified BOOLEAN NOT NULL DEFAULT FALSE, phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE, mfa_type VARCHAR(20), last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- your columns
    display_name VARCHAR(60), birth_date DATE, plan VARCHAR(20) NOT NULL DEFAULT 'FREE',
    company_id VARCHAR(40), internal_score INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT uq_sample_users_email UNIQUE (email), CONSTRAINT uq_sample_users_username UNIQUE (username)
);
```

### 3. Run your migration with your own Flyway bean

The JPA adapter defines its own `Flyway` bean (history table `flyway_schema_history_auth`). Because a `Flyway` bean
already exists, **Spring Boot's automatic Flyway backs off, and migrations in `db/migration` never run, with no error.**
Declare your own bean with your own location and history table
([`SampleFlywayConfig`](../../sample/backend/src/main/java/dev/tsk/sample/user/SampleFlywayConfig.java)):

```java
@Configuration
public class SampleFlywayConfig {

    @Bean
    Flyway sampleFlyway(DataSource dataSource) {        // order relative to the library's Flyway does not matter
        Flyway flyway = Flyway.configure()
                .dataSource(dataSource)
                .locations("classpath:db/sample/migration")
                .table("flyway_schema_history_sample")
                .baselineOnMigrate(true)
                .baselineVersion("0")                   // NOT the default 1, see below
                .load();
        flyway.migrate();
        return flyway;
    }

    @Bean
    static EntityManagerFactoryDependsOnPostProcessor sampleFlywayDependsOn() {
        return new EntityManagerFactoryDependsOnPostProcessor("sampleFlyway", "tskAuthFlyway");
    }
}
```

Notes:
- **Baseline version.** Your history table is new but the schema is not empty (the library's tables may be there).
  Flyway then needs a baseline. With the default version 1 it would treat your own V1 as already applied and skip it.
  Use `0`.
- **Order does not matter.** Your migration may run before or after the library's: the library also baselines at
  version 0, so it applies its own V1 even if your tables already exist. (Older versions baselined at 1, skipped their
  own V1 and failed at V2 with `relation "auth_sessions" does not exist`; they needed `@DependsOn("tskAuthFlyway")` on
  your bean. If you still use such a version, add it.)
- Set `spring.flyway.enabled: false` so nobody expects Boot's Flyway to run.

### 4. Nothing to do: the adapter finds your class

The adapter registers its own entity package **in addition to** the packages of your `@SpringBootApplication` class,
so your user class (and your other entities and repositories) are found without any `@EntityScan`. With exactly one
class that extends the base user, the adapter uses it. With several, startup fails and `tsk.auth.user.type` names the
one to use.

> **Older versions** declared a plain `@EntityScan` for the adapter's package, which **replaces** Spring Boot's default
> "scan the package of the main class". Your class then silently never registered and the adapter fell back to its
> minimal `TskJpaUser`; the only symptom was a warning such as
> `tsk.auth.user.read-only-fields names 'companyId', but TskJpaUser has no such field`. On such a version declare
> `@EntityScan(basePackages = {"your.package", "dev.tsk.auth.adapter.jpa.entity"})` (and the matching
> `@EnableJpaRepositories` if you use Spring Data). Read the startup log either way: that warning is how you notice the
> adapter picked `TskJpaUser`.

### 5. Switch off Hibernate's persist-time validation if a field is required

Bean Validation annotations on your fields are also enforced by Hibernate when the entity is **persisted**. The
library already validates your fields at sign-up and on `PATCH`. But users created by other paths (the bootstrap
owner, social login) have no `displayName`, so their insert fails with `ConstraintViolationException ... during
persist time` and the app stops at startup. Either make such fields optional in the entity, or turn Hibernate's check
off:

```yaml
spring:
  jpa:
    properties:
      jakarta.persistence.validation.mode: none
```

## What you get (all verified)

| Where | What happens |
|---|---|
| `POST /v1/auth/accounts` | Your fields in the JSON body are converted to the declared types and validated. The user is created as your class. A required field that is missing is `400 {"errors":{"displayName":"must not be blank"}}`; a wrong enum value is `400 "must be one of [FREE, PRO]"`; a bad date is `400 "must be a valid ISO-8601 date or time"`. **Nothing is saved when anything is invalid.** |
| `GET /v1/auth/accounts/{id}` | Your fields appear next to the base ones (`email`, `status`, `role`, `providers`...). |
| `PATCH /v1/auth/accounts/{id}` | Only the fields you send change. `null` clears an optional field. A bad value is a `400` and changes nothing. |
| Admin user views | Your fields are in them too. |

```http
POST /v1/auth/accounts
{ "email": "ana@acme.io", "password": "long-password-1", "displayName": "Ana Lima", "birthDate": "1994-05-01", "plan": "PRO" }
```

## `@Sensitive`: fields no endpoint touches

Mark a field `@Sensitive` (`dev.tsk.auth.core.user.Sensitive`) and the library's endpoints never touch it:
- **never returned**: not in the profile, not in the admin views;
- **never accepted**: a sign-up or PATCH that sends it is processed as if the field did not exist (the response is the
  same as for a field that really does not exist). In the sample, signing up with `"internalScore": 999` stores `0`.

Use it for anything only the server should decide: an internal score, a billing id, a tenant key. Your own code can
still read and set it.

## Read-only fields

List a field in `tsk.auth.user.read-only-fields` and it is **shown** in the profile but a client **cannot set it**,
neither at sign-up nor with PATCH (in the sample, `companyId` stays empty even when sign-up sends one). Your own server
code sets it, for example in a `PostRegistrationHook`. A `final` field is read-only automatically.

## Which fields count

Every field declared by your class and by your own superclasses, except `static` and `transient` fields, ids and
versions, `@Transient`, and database relations or references to other entities (they are a lazy-loading hazard and an
easy way to expose too much; serve them from your own endpoint).

A custom field cannot reuse a name the profile already carries (`email`, `role`, `providers`, `status`, `name`,
`createdAt`...). Startup fails and tells you to rename it or mark it `@Sensitive`.

## Settings

| Property | Default | Meaning |
|---|---|---|
| `tsk.auth.user.type` | unset | Needed only when several classes extend the base user. |
| `tsk.auth.user.custom-fields` | `true` | `false` turns the feature off. |
| `tsk.auth.user.sensitive-fields` | empty | Names treated as `@Sensitive`, for a field you cannot annotate. |
| `tsk.auth.user.read-only-fields` | empty | Names shown but never changed by a client. |
| `tsk.auth.user.unknown-fields` | `ignore` | What to do with an unknown or protected field in a request: `ignore` drops it, `reject` answers 400. |

A property naming a field the user class does not have is logged as a warning. Read the startup log: it is how you
notice that the adapter picked `TskJpaUser` instead of your class.

## Good to know

- Nothing is written until everything is valid. A bad request cannot leave a half-updated user.
- Base fields keep their own rules. `status`, `emailVerified`, `roles` and similar cannot be set this way.
- Things a client must not choose (a default role, a tenant): use a `PostRegistrationHook`, or give the field a default
  value in your class and mark it `@Sensitive`.
- Your class needs a no-argument constructor (it may be `protected`).
