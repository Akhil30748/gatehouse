package dev.gatehouse.gateway;

import dev.gatehouse.core.DpopVerifier;
import dev.gatehouse.core.JwksClient;
import dev.gatehouse.core.ReplayCache;
import dev.gatehouse.core.RequestAuthenticator;
import dev.gatehouse.core.TokenVerifier;
import dev.gatehouse.gateway.GatewayProperties.Route;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Configuration
class GatewayConfig {
    @Bean
    @ConditionalOnMissingBean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    RouteTable routeTable(GatewayProperties properties) {
        return new RouteTable(properties.routes());
    }

    @Bean
    JwksClient jwksClient(GatewayProperties properties, Clock clock) {
        return new JwksClient(URI.create(properties.authServer() + "/oauth2/jwks"), clock, Duration.ofSeconds(properties.jwksRefetchSeconds()));
    }

    @Bean
    RequestAuthenticator requestAuthenticator(GatewayProperties properties, JwksClient keys, Clock clock) {
        TokenVerifier tokens = new TokenVerifier(keys, properties.issuer(), properties.audience(), clock, Duration.ofSeconds(30));
        return new RequestAuthenticator(tokens, new DpopVerifier(new ReplayCache(clock, 500_000), clock, Duration.ofSeconds(60)));
    }

    @Bean
    Introspector introspector(GatewayProperties properties) {
        return new Introspector(properties.authServer(), properties.clientId(), properties.clientSecret());
    }

    @Bean
    RateLimiter rateLimiter() {
        return new RateLimiter(System::nanoTime);
    }

    /**
     * Read-only views of the gateway for the lab page: the route table, the state of each circuit
     * and a live feed of decisions. Off unless lab mode is on, because a real deployment should
     * not publish its policy or its traffic.
     */
    @RestController
    static class Lab {
        private final GatewayProperties properties;
        private final GatewayFilter filter;
        private final DecisionLog log;

        Lab(GatewayProperties properties, GatewayFilter filter, DecisionLog log) {
            this.properties = properties;
            this.filter = filter;
            this.log = log;
        }

        @GetMapping("/gateway/status")
        ResponseEntity<Map<String, Object>> status() {
            if (!properties.lab()) {
                return ResponseEntity.notFound().build();
            }
            List<Map<String, Object>> routes = new ArrayList<>();
            for (Route route : properties.routes()) {
                Map<String, Object> view = new LinkedHashMap<>();
                view.put("id", route.id());
                view.put("path", route.path());
                view.put("methods", route.methods());
                view.put("access", route.access());
                view.put("scopes", route.scopes());
                view.put("roles", route.roles());
                view.put("introspect", route.introspect());
                view.put("burst", route.burst());
                view.put("per_second", route.perSecond());
                view.put("circuit", filter.breaker(route.id()).state().name());
                routes.add(view);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("routes", routes);
            body.put("counts", log.counts());
            body.put("recent", log.recent(30));
            body.put("breaker", Map.of("failures", properties.breakerFailures(), "open_seconds", properties.breakerOpenSeconds()));
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
        }

        @GetMapping("/gateway/events")
        ResponseEntity<SseEmitter> events() {
            if (!properties.lab()) {
                return ResponseEntity.notFound().build();
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).header("X-Accel-Buffering", "no").body(log.subscribe());
        }
    }
}
