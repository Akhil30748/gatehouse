package dev.gatehouse.auth;

import dev.gatehouse.auth.Models.Client;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Small supporting pieces: sign-in throttling, response headers and first-run data. */
final class Support {
    private Support() {}

    /** Headers every response from this server carries. */
    @Component
    static class SecurityHeaders extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            // No scripts are allowed at all; the sign-in pages need only a stylesheet, fonts and a form.
            response.setHeader("Content-Security-Policy",
                    "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'");
            response.setHeader("X-Content-Type-Options", "nosniff");
            response.setHeader("X-Frame-Options", "DENY");
            response.setHeader("Referrer-Policy", "no-referrer");
            if (!request.getRequestURI().startsWith("/oauth2/assets/") && !request.getRequestURI().equals("/oauth2/jwks")) {
                response.setHeader("Cache-Control", "no-store");
            }
            chain.doFilter(request, response);
        }
    }

    /** Creates the accounts and clients the server needs to be usable the first time it starts. */
    @Component
    static class FirstRun implements ApplicationRunner {
        private static final Logger LOG = LoggerFactory.getLogger(FirstRun.class);
        private final Stores stores;
        private final AuthProperties properties;
        private final PasswordHasher hasher;

        FirstRun(Stores stores, AuthProperties properties, PasswordHasher hasher) {
            this.stores = stores;
            this.properties = properties;
            this.hasher = hasher;
        }

        @Override
        public void run(ApplicationArguments args) {
            if (!properties.adminUser().isBlank() && !properties.adminPassword().isBlank()) {
                user(properties.adminUser(), "Administrator", properties.adminPassword(), Set.of("admin", "user"), false);
            }
            if (!properties.gatewaySecret().isBlank()) {
                stores.saveClient(new Client("gateway", "Gatehouse gateway", ClientAuthenticator.secretHash(properties.gatewaySecret()),
                        Set.of(), Set.of("introspect"), Set.of(), false, true, 0));
            }
            if (!properties.demo()) {
                return;
            }
            LOG.warn("Demo mode is on: sample accounts with a published password exist. Turn it off for real use.");
            user("asha", "Asha Rao", properties.demoPassword(), Set.of("user"), true);
            user("ravi", "Ravi Kumar", properties.demoPassword(), Set.of("user"), true);
            user("admin", "Site Admin", properties.demoPassword(), ordered("admin", "user"), true);
            stores.saveClient(new Client("lab-spa", "Gatehouse Lab", null, Set.of(properties.url("/lab.html")),
                    ordered("authorization_code", "refresh_token"),
                    ordered("openid", "profile", "notes:read", "notes:write", "admin"), true, false, 0));
            if (!properties.reportsSecret().isBlank()) {
                stores.saveClient(new Client("reports-service", "Nightly reports job", ClientAuthenticator.secretHash(properties.reportsSecret()),
                        Set.of(), Set.of("client_credentials"), ordered("notes:read", "stats:read"), false, true, 0));
            }
        }

        private void user(String username, String name, String password, Set<String> roles, boolean sample) {
            if (stores.userByName(username).isEmpty()) {
                stores.createUser(username, name, hasher.hash(password.toCharArray()), roles, sample);
            }
        }

        private static Set<String> ordered(String... values) {
            return new LinkedHashSet<>(List.of(values));
        }
    }
}

/**
 * Slows password guessing: after five wrong passwords for one username, that username is
 * refused for a minute. The gateway separately limits how fast any one address can try.
 */
@Component
class LoginThrottle {
    private static final int MAX_FAILURES = 5;
    private static final long LOCK_MILLIS = 60_000;
    private static final int MAX_TRACKED = 50_000;

    private record Entry(int failures, long lockedUntil, long touched) {}

    private final ConcurrentHashMap<String, Entry> entries = new ConcurrentHashMap<>();
    private final Clock clock;

    LoginThrottle(Clock clock) {
        this.clock = clock;
    }

    boolean locked(String username) {
        Entry entry = entries.get(username);
        return entry != null && entry.lockedUntil() > clock.millis();
    }

    void failed(String username) {
        long now = clock.millis();
        if (entries.size() >= MAX_TRACKED) {
            entries.values().removeIf(entry -> entry.touched() + LOCK_MILLIS < now);
        }
        entries.merge(username, new Entry(1, 0, now), (old, fresh) -> {
            // Failures older than the lock period no longer count against the account.
            int failures = old.touched() + LOCK_MILLIS < now ? 1 : old.failures() + 1;
            return new Entry(failures, failures >= MAX_FAILURES ? now + LOCK_MILLIS : 0, now);
        });
    }

    void succeeded(String username) {
        entries.remove(username);
    }
}
