# Event streaming: Kafka, Redis and RabbitMQ

Every auth event (a login, a new user, a revoked session, a role change and so on) goes through one interface,
`AuthEventPublisher`. Out of the box it does nothing. Add a broker module and the events go to that broker, and the
modules that read events back (such as notifications) read them from the same broker.

**Kafka is the default broker** and the one to use in production. Redis Streams, Redis Pub/Sub and RabbitMQ sit
behind the same interfaces, so you can try event streaming with the Redis or RabbitMQ you already run, without pulling
up a Kafka container. The event and its JSON are the same on every broker, and so is what the notifications module does
with it.

## Pick a broker

| Broker | Module | Switch it on | Events are kept? | Failed events |
|---|---|---|---|---|
| **Kafka** (default) | `auth-kafka-producer` + `spring-kafka` | `tsk.auth.kafka.enabled: true` | Yes, in the topic | Retry topics, then `auth-events.DLT` |
| Redis Streams | `auth-redis-events` + `spring-boot-starter-data-redis` | `tsk.auth.redis.events.enabled: true` | Yes, in the stream (trimmed to `max-length`) | Stay pending; retried when the consumer starts again |
| Redis Pub/Sub | `auth-redis-events` + `spring-boot-starter-data-redis` | `tsk.auth.redis.events.enabled: true` and `mode: pubsub` | No (best effort) | Logged and dropped |
| RabbitMQ | `auth-rabbitmq-events` + `spring-boot-starter-amqp` | `tsk.auth.rabbitmq.enabled: true` | Yes, in a durable queue | Dead-letter queue `<queue>.dlq` |

With several instances, every instance receives each Pub/Sub event; the notifications store skips the copies by event
id. Streams, Kafka and RabbitMQ share the work among instances instead.

Switch on one broker. Without any, events stay in the application (the no-op default, or the notifications module's
direct database path with `tsk.auth.notifications.enabled: true`).

## How it fits together

```
AuthEventPublisher ──► TskBrokerAuthEventPublisher ──► TskEventSender ──► Kafka / Redis Stream / Redis channel / RabbitMQ
                         (builds TskAuthEventMessage,     (one per broker)
                          writes JSON, never throws)

Kafka / Redis / RabbitMQ listener ──► TskAuthEventDispatcher ──► every TskAuthEventHandler
                                       (reads the JSON)           (for example the notifications module's)
```

The shared pieces live in `auth-events`:

| Interface or class | What it is |
|---|---|
| `TskAuthEventMessage` | The event on the wire: `eventId`, `eventType`, `aggregateId`, `aggregateType`, `timestamp`, `source`, `version`, `metadata`. |
| `TskEventSender` | The port a broker implements: send one event as JSON. |
| `TskBrokerAuthEventPublisher` | The `AuthEventPublisher` for any sender. A broker that is down never breaks a login. |
| `TskAuthEventHandler` | The port a consumer implements. Throw to have the broker retry. |
| `TskAuthEventDispatcher` | Hands each event a listener read to every handler. |

Every bean is replaceable: register your own `TskEventSender`, `AuthEventPublisher`, listener or handler and the
module's own backs off. To use another broker, write a `TskEventSender` and pass it to `TskBrokerAuthEventPublisher`.

## Settings

### Kafka

| Setting | Default | What it does |
|---|---|---|
| `tsk.auth.kafka.enabled` | `false` | Publish events to Kafka. |
| `tsk.auth.kafka.bootstrap-servers` | `localhost:9092` | Where Kafka is. |
| `tsk.auth.kafka.topic` | `auth-events` | The topic. |
| `tsk.auth.kafka.consumer.enabled` | `true` | Read the topic back for the handlers (needs `spring-kafka`). |
| `tsk.auth.kafka.consumer.group-id` | `tsk-auth-notifications` | The consumer group. |

### Redis Streams and Pub/Sub

| Setting | Default | What it does |
|---|---|---|
| `tsk.auth.redis.events.enabled` | `false` | Publish events to Redis. Uses the application's `StringRedisTemplate`. |
| `tsk.auth.redis.events.mode` | `stream` | `stream` (kept, read by consumer groups) or `pubsub` (best effort). |
| `tsk.auth.redis.events.key` | `tsk:auth:events` | The stream key, or the channel in `pubsub` mode. |
| `tsk.auth.redis.events.max-length` | `100000` | About how many entries the stream keeps. `0` keeps everything. |
| `tsk.auth.redis.events.consumer.enabled` | `true` | Read the events back for the handlers. |
| `tsk.auth.redis.events.consumer.group` | `tsk-auth-notifications` | The stream's consumer group. |
| `tsk.auth.redis.events.consumer.name` | the application name | This instance's name in the group. Keep it the same across restarts so pending events are picked up. |

### RabbitMQ

| Setting | Default | What it does |
|---|---|---|
| `tsk.auth.rabbitmq.enabled` | `false` | Publish events to RabbitMQ. Uses the application's `RabbitTemplate`. |
| `tsk.auth.rabbitmq.exchange` | `tsk.auth.events` | The durable topic exchange. The routing key is the event type, such as `LOGIN_FAILURE`. |
| `tsk.auth.rabbitmq.queue` | `tsk-auth-notifications` | The durable queue the handlers read, bound with `#`. Its dead-letter queue is `<queue>.dlq`. |
| `tsk.auth.rabbitmq.consumer.enabled` | `true` | Read the events back for the handlers. |
| `tsk.auth.rabbitmq.consumer.auto-startup` | `true` | Start reading when the application starts. |

## Try it without Kafka

With the Redis you may already run for caching:

```xml
<dependency>
    <groupId>store.kulkarni.tsk</groupId>
    <artifactId>auth-redis-events</artifactId>
</dependency>
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-data-redis</artifactId>
</dependency>
```

```yaml
tsk:
  auth:
    redis:
      events:
        enabled: true      # mode: stream by default
```

Sign in once and look at the stream with `redis-cli XRANGE tsk:auth:events - +`. With `auth-notifications` on the
classpath, the notification shows up at `GET /v1/auth/notifications` as it would with Kafka.

Moving to Kafka later is a dependency and a setting: swap the module and set `tsk.auth.kafka.enabled: true`. Consumers
that read the JSON need no change.
