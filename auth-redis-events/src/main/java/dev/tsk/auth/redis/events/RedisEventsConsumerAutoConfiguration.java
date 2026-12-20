package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;

/**
 * Reads the events back from Redis for whatever handles them (the {@link TskAuthEventDispatcher} exists, for example
 * because auth-notifications is on the classpath). On with tsk.auth.redis.events.enabled=true; switch the reading
 * side off with tsk.auth.redis.events.consumer.enabled=false.
 *
 *   tsk.auth.redis.events.consumer.group   consumer group for the stream (default tsk-auth-notifications)
 *   tsk.auth.redis.events.consumer.name    this instance's name in the group (default the application name)
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.events.TskEventsAutoConfiguration",
        "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration"})
@ConditionalOnClass(StringRedisTemplate.class)
@ConditionalOnExpression("${tsk.auth.redis.events.enabled:false} and ${tsk.auth.redis.events.consumer.enabled:true}")
public class RedisEventsConsumerAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "tsk.auth.redis.events", name = "mode", havingValue = "stream", matchIfMissing = true)
    static class StreamConsumer {

        @Bean
        @ConditionalOnBean({TskAuthEventDispatcher.class, StringRedisTemplate.class})
        @ConditionalOnMissingBean(TskRedisStreamEventListener.class)
        public TskRedisStreamEventListener tskRedisStreamEventListener(
                StringRedisTemplate redis, TskAuthEventDispatcher dispatcher,
                @Value("${tsk.auth.redis.events.key:tsk:auth:events}") String key,
                @Value("${tsk.auth.redis.events.consumer.group:tsk-auth-notifications}") String group,
                @Value("${tsk.auth.redis.events.consumer.name:${spring.application.name:tsk-auth}}") String name) {
            return new TskRedisStreamEventListener(redis, dispatcher, key, group, name);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "tsk.auth.redis.events", name = "mode", havingValue = "pubsub")
    static class PubSubConsumer {

        @Bean
        @ConditionalOnBean({TskAuthEventDispatcher.class, StringRedisTemplate.class})
        @ConditionalOnMissingBean(TskRedisPubSubEventListener.class)
        public TskRedisPubSubEventListener tskRedisPubSubEventListener(TskAuthEventDispatcher dispatcher) {
            return new TskRedisPubSubEventListener(dispatcher);
        }

        @Bean
        @ConditionalOnBean(TskRedisPubSubEventListener.class)
        @ConditionalOnMissingBean(name = "tskAuthRedisEventListenerContainer")
        public RedisMessageListenerContainer tskAuthRedisEventListenerContainer(
                StringRedisTemplate redis, TskRedisPubSubEventListener listener,
                @Value("${tsk.auth.redis.events.key:tsk:auth:events}") String channel) {
            RedisMessageListenerContainer container = new RedisMessageListenerContainer();
            container.setConnectionFactory(redis.getRequiredConnectionFactory());
            container.addMessageListener(listener, new ChannelTopic(channel));
            return container;
        }
    }
}
