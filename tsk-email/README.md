# tsk-email

A small, reusable email library for Spring Boot. It knows nothing about authentication; `tsk-auth`
reaches it through the `auth-mailer` module.

## Build order

`tsk-email` is **not** a child of the tsk-auth parent. It is listed in the root `pom.xml` `<modules>`
only so one `mvn install` builds everything. When building modules separately, install this one first:

```
mvn -pl tsk-email -am install
```

Coordinates: `store.kulkarni.tsk:tsk-email:2.0.0`.

## Delivery: the outbox

With `tsk.email.async=true` (the default) `send` stores the message in an **outbox** and returns at once.
Background workers then deliver it:

- A failed attempt is retried with growing waits (30s, 1m, 2m, ... up to 30m, with some random spread).
- After `max-attempts`, or at once when the server rejects every recipient for good, the message is **dead**:
  it is kept for inspection, the optional `EmailFailureListener` bean is told, and `EmailOutbox.requeue(id)`
  sends it again.
- Each message carries its outbox id in the `X-Tsk-Outbox-Id` header. Call `EmailOutbox.recordBounce(id, type, reason)`
  from your provider's bounce or complaint webhook; a hard bounce stops a message that has not gone out yet.
- Delivery is **at least once**: an instance that dies after the server accepted a message but before recording it
  will see it sent again by another worker once its lease runs out.
- The message body (links, codes) is removed from the store once it is sent. Sent and dead entries are deleted
  after `retention`.

Where the outbox lives is `tsk.email.outbox.store`. The default, `auto`, uses MongoDB when `auth-adapter-mongo` is
on the classpath and memory otherwise. An in-memory outbox logs a warning at startup, because mail still waiting to be
sent (password-reset and sign-in links included) is lost when the application stops.

| store | Survives a restart | Shared by instances | Comes from |
|---|---|---|---|
| `auto` (default) | with Mongo, yes | with Mongo, yes | `mongo` when auth-adapter-mongo is present, else `memory` |
| `memory` | no | no | tsk-email; holds at most `queue-capacity` waiting messages, a full outbox drops and reports |
| `jpa` | yes | yes | tsk-auth `auth-adapter-jpa` (table `tsk_email_outbox`, Flyway migration V20) |
| `mongo` | yes | yes | tsk-auth `auth-adapter-mongo` (collection `tsk_email_outbox`) |
| `redis` | as far as Redis persistence is configured | yes | tsk-auth `auth-cache` |

Naming a store whose module is missing fails startup with a message saying what to add. Any other
`EmailOutboxStore` bean replaces the store.

```yaml
tsk:
  email:
    outbox:
      store: jpa            # auto (default) | memory | jpa | mongo | redis
      max-attempts: 6
      initial-backoff: 30s
      multiplier: 2.0
      max-backoff: 30m
      batch-size: 20
      poll-interval: 5s     # new mail is picked up at once; this is for retries and other instances' mail
      lease: 2m             # longer than one send
      retention: 7d         # 0 keeps finished entries
```

### Encryption, expiry, a store that is down, owner alerts

```yaml
tsk:
  email:
    outbox:
      encryption:
        key: ${EMAIL_OUTBOX_KEY}    # openssl rand -base64 32; the same on every instance
        previous-keys: []           # rotate by moving the old key here
      expiry:                       # added to the defaults below
        INVITATION: 7d
      default-expiry: 24h           # other types; 0 = never
      direct-send-when-store-fails: true
    alerts:
      to: ops@example.com           # off until set
      min-interval: 15m             # at most one alert mail in this time
      check-interval: 30s
      backlog: 20                   # alert when this many wait; 0 = off
```

- **Encryption** (AES-256-GCM): the store never holds a readable code, link or address, and a payload copied to
  another entry does not decrypt. A durable store without a key logs a warning at startup. Turn it on while the
  outbox is empty: once it is on, messages stored unencrypted are refused (they become dead letters).
- **Expiry**: a message older than its type allows is given up on (`dead: expired`) instead of being sent late.
  Defaults: `OTP` 10m, `MAGIC_LINK` 15m, `PASSWORD_RESET` 15m, `VERIFY_EMAIL` 1h. Match these to your own token
  lifetimes if you changed them.
- **Store down**: when the store throws, the message gets one direct attempt on the background executor, without
  retries, and the failure listener is told. With `direct-send-when-store-fails: false` the error reaches the caller.
- **Owner alerts** go straight to the transport, so they still arrive when the store is down. They collect dead
  letters, bounces, a full or unreachable store and a growing backlog into one mail per `min-interval`, and carry only
  a subject, a masked address and a reason. Your own `EmailFailureListener` bean is still called.

With `async=false` there is no outbox: `send` talks to the server on the caller's thread and throws on failure.

## Configuration

```yaml
tsk:
  email:
    provider: smtp                    # none (default) | smtp
    from-address: you@gmail.com       # for Gmail this must equal spring.mail.username
    from-name: My App
    async: true
    threads: 2                        # outbox workers
    queue-capacity: 100               # in-memory outbox size; see "Delivery: the outbox"
    templates:
      location: /etc/myapp/email       # optional; overrides the built-in templates
    branding:
      app-name: My App
      accent-color: "#2563eb"
      support-url: https://myapp.example.com/help

spring:
  mail:                               # standard Spring Boot mail settings
    host: smtp.gmail.com
    port: 587
    username: you@gmail.com
    password: ${MAIL_APP_PASSWORD}    # a Gmail app password, from the environment
    properties:
      mail.smtp.auth: true
      mail.smtp.starttls.enable: true
```

Gmail's free tier allows only a few messages a day: keep tests offline.
Startup fails with a message naming what to set if `provider=smtp` has no `spring.mail.host` or no valid
`from-address`.

## Several providers (`provider: chain`)

`provider` takes one value, so to use a free SMTP account first and a paid one after a daily limit, name them in order:

```yaml
tsk:
  email:
    provider: chain
    chain: smtp:450,ses             # NAME[:daily-limit], tried in order; no limit = unlimited
    accounts:
      smtp: {host: smtp.gmail.com, port: 587, username: me@gmail.com, password: ${GMAIL_APP_PASSWORD}, from-address: me@gmail.com}
      ses:  {host: email-smtp.us-east-1.amazonaws.com, username: ${SES_SMTP_USER}, password: ${SES_SMTP_PASSWORD}, from-address: no-reply@example.com}
```

- A provider is used until it has sent its limit **today (UTC)**, then the next takes over.
- A provider that fails is skipped for that message too, and the failed attempt does not count against its limit.
- Each account has its own `from-address` / `from-name`: Gmail insists on the account's own address, SES on a verified identity.
- Every account is an SMTP endpoint (SES through its SMTP interface); `spring.mail.*` is not used.
- The count is in memory: it resets on restart and is per instance. Several instances sharing one cap would need a shared counter.
- A misconfiguration (unknown name, non-positive limit, missing host or sender) fails startup with a message naming what to set.

## Sending

```java
EmailMessage message = EmailMessage.builder()
        .to("alice@example.com").subject("Hello").html("<p>Hi</p>").text("Hi")
        .header("List-Unsubscribe", "<https://app.example.com/unsubscribe/abc>")
        .header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")
        .build();
emailSender.send(message);
```

Supports to/cc/bcc/reply-to, HTML and plain text, custom headers, attachments and inline images.
Everything is validated when the message is built (see Safety).

To add a provider (Resend, SES, ...) implement `EmailSender` and expose it as a bean: the SMTP and no-op
beans back off.

## A different sender per mail type

Every message from the auth mailer carries a `type`: `VERIFY_EMAIL`, `PASSWORD_RESET`, `OTP`, `MAGIC_LINK`,
`INVITATION`, or the event name for alert mail (such as `PASSWORD_CHANGED` or `USER_CREATED`).

```yaml
tsk:
  email:
    from-address: notifications@example.com   # used for every type not listed below
    identities:
      security:
        address: security@example.com
        from-name: My App Security            # optional
        reply-to: support@example.com         # optional
        types: VERIFY_EMAIL,PASSWORD_RESET,OTP
```

The provider must be allowed to send as each address (a verified domain covers them all; a Gmail account
does not). A bad address or a type listed twice stops startup. A custom `EmailSender` bean is not wrapped
for you: use `SenderIdentityEmailSender.wrap(sender, properties.getIdentities())`.

## Templates

A template is three optional files per key, so non-developers can edit them:

```
VERIFY_EMAIL.subject.txt     Verify your email for {{app.name}}
VERIFY_EMAIL.html            <p>Hi {{user.name}}, <a href="{{link}}">verify</a></p>
VERIFY_EMAIL.txt             Hi {{user.name}}, verify here: {{link}}
```

Lookup order (first source that has the key wins; lowest `@Order` first):

1. Any `TemplateSource` bean you add (for example one backed by a database), at the order you give it
2. `tsk.email.templates.location` folder (order 100): read on every send, so edits are live
3. `tsk-email/templates/` on the classpath (order 200): the built-in defaults

### Placeholders

- `{{user.name}}`: a path into the context, converted to text and **HTML-escaped** in HTML.
- `{{#if user.city}}...{{/if}}`: shown only when the value is present. One level, no nesting.
- Nothing else: no expressions, no method calls, no includes. Substituted values are never rescanned.

Pass your objects and the paths follow their fields (read the way Jackson writes JSON, so `@JsonIgnore`
hides a field):

```java
Map<String,Object> ctx = TemplateContext.builder().put("user", user).put("link", url).build();
RenderedEmail mail = renderer.render("VERIFY_EMAIL", ctx, new LayoutExtras(footerHtml, footerText));
```

### Schemas

Register a `TemplateSchema` (through a `TemplateSchemaProvider` bean) to describe a message: which
fields exist, which must have a value, which must be http(s) links, and what the body must keep (such as
the verification link). With a schema, only declared paths render, so handing in a whole entity does not
expose its other fields. `TemplateValidator.validate(template, schema)` returns plain-language problems
for a draft (unknown placeholders, missing required content, unbalanced blocks, scripts and event
handlers in HTML, size limits). Expose the registry (`TemplateSchemaRegistry.all()`) from your own
endpoint so an editor can see what each message accepts.

### Fixed header and footer

Editable text is only the body. The `EmailLayout` adds the header, footer, support link and any
`LayoutExtras` your code supplies (an unsubscribe line, say), so required footer content cannot be edited
away. Replace the look by defining your own `EmailLayout` bean.

## Safety rules built in

- Header injection: addresses, subject, names and header values containing CR/LF or control characters
  are rejected; subjects rendered from templates have them stripped. `From`, `To`, `Subject`, `Content-Type`
  and the like cannot be set as custom headers.
- Logs carry only masked addresses (`a***@example.com`) and subjects; never a body, link, code or token.
  `EmailMessage.toString()` and `RenderedEmail.toString()` hide bodies.
- Failures (`EmailDeliveryException`, `EmailFailure`) carry the provider and an exception class: no
  recipient, link or provider response.
- Links in URL fields must be http(s); recipients are capped at 50; attachments at 10 MB in total.
- SMTP connection, read and write timeouts default to 5s, 10s and 10s unless you set your own.
