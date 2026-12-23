package dev.gatehouse.auth;

import dev.gatehouse.core.DpopVerifier;
import dev.gatehouse.core.ReplayCache;
import java.time.Clock;
import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
class AuthConfig {
    @Bean
    @ConditionalOnMissingBean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    DpopVerifier dpopVerifier(Clock clock) {
        return new DpopVerifier(new ReplayCache(clock, 200_000), clock, Duration.ofSeconds(60));
    }

    @Bean
    PasswordHasher passwordHasher(AuthProperties properties) {
        return new PasswordHasher(properties.passwordIterations());
    }
}
