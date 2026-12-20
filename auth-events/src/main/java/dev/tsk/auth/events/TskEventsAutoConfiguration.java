package dev.tsk.auth.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Registers the {@link TskAuthEventDispatcher} when at least one {@link TskAuthEventHandler} exists (for example
 * auth-notifications'). Each broker module's listener only starts when this dispatcher exists, so nothing is consumed
 * when nobody handles the events.
 */
// After the modules that register handlers, so @ConditionalOnBean sees them.
@AutoConfiguration(afterName = "dev.tsk.auth.notifications.config.NotificationsAutoConfiguration")
public class TskEventsAutoConfiguration {

    @Bean
    @ConditionalOnBean(TskAuthEventHandler.class)
    @ConditionalOnMissingBean(TskAuthEventDispatcher.class)
    public TskAuthEventDispatcher tskAuthEventDispatcher(ObjectProvider<TskAuthEventHandler> handlers,
                                                         ObjectProvider<ObjectMapper> objectMapper) {
        return new TskAuthEventDispatcher(handlers.orderedStream().toList(),
                TskEventJson.forEvents(objectMapper.getIfAvailable(ObjectMapper::new)));
    }
}
