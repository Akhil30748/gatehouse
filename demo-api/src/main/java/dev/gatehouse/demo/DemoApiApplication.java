package dev.gatehouse.demo;

import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.JwksClient;
import dev.gatehouse.core.TokenException;
import dev.gatehouse.core.TokenVerifier;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * A small notes service that sits behind the gateway, so the gateway has something real to protect.
 *
 * <p>It does not trust the network. Each request's token is verified again here, and the owner of
 * a note is always the token's subject, never a value the caller supplies. Notes are kept in
 * memory and are lost on restart; this service exists to be protected, not to store data.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class DemoApiApplication {
    public static void main(String[] args) {
        start(args);
    }

    public static ConfigurableApplicationContext start(String... args) {
        return new SpringApplicationBuilder(DemoApiApplication.class)
                .properties("spring.config.name=demo")
                .run(args);
    }

    @ConfigurationProperties("gatehouse.demo")
    public record DemoProperties(
            @DefaultValue("http://localhost:9000") String issuer,
            @DefaultValue("gatehouse-api") String audience,
            @DefaultValue("http://localhost:9001/oauth2/jwks") String jwksUri) {}

    @Bean
    TokenVerifier tokenVerifier(DemoProperties properties) {
        Clock clock = Clock.systemUTC();
        return new TokenVerifier(new JwksClient(URI.create(properties.jwksUri()), clock, Duration.ofSeconds(10)),
                properties.issuer(), properties.audience(), clock, Duration.ofSeconds(30));
    }

    record Note(String id, String text, long createdAt) {}

    record NewNote(String text) {}

    record Mode(boolean broken) {}

    static class Forbidden extends RuntimeException {
        Forbidden(String message) {
            super(message);
        }
    }

    static class BadRequest extends RuntimeException {
        BadRequest(String message) {
            super(message);
        }
    }

    @RestController
    static class Api {
        private static final int MAX_NOTES = 50;
        private static final int MAX_LENGTH = 280;

        private final TokenVerifier verifier;
        private final Map<String, List<Note>> notes = new ConcurrentHashMap<>();
        private final AtomicBoolean broken = new AtomicBoolean();
        private final AtomicLong unstableCalls = new AtomicLong();

        Api(TokenVerifier verifier) {
            this.verifier = verifier;
        }

        @GetMapping("/api/notes")
        Map<String, Object> list(HttpServletRequest request) {
            AccessToken token = caller(request, "notes:read");
            List<Note> mine = notesOf(token.subject());
            synchronized (mine) {
                return Map.of("owner", token.subject(), "notes", List.copyOf(mine));
            }
        }

        @PostMapping("/api/notes")
        ResponseEntity<Note> create(HttpServletRequest request, @RequestBody NewNote body) {
            AccessToken token = caller(request, "notes:write");
            String text = body.text() == null ? "" : body.text().strip();
            if (text.isEmpty() || text.length() > MAX_LENGTH) {
                throw new BadRequest("A note needs between 1 and " + MAX_LENGTH + " characters.");
            }
            List<Note> mine = notesOf(token.subject());
            Note note = new Note(UUID.randomUUID().toString(), text, System.currentTimeMillis());
            synchronized (mine) {
                if (mine.size() >= MAX_NOTES) {
                    throw new BadRequest("This account already has " + MAX_NOTES + " notes. Delete one first.");
                }
                mine.add(note);
            }
            return ResponseEntity.status(201).body(note);
        }

        @DeleteMapping("/api/notes/{id}")
        ResponseEntity<Void> delete(HttpServletRequest request, @PathVariable String id) {
            AccessToken token = caller(request, "notes:write");
            List<Note> mine = notesOf(token.subject());
            boolean removed;
            synchronized (mine) {
                // Only the caller's own list is searched, so one user can never delete another's note.
                removed = mine.removeIf(note -> note.id().equals(id));
            }
            return ResponseEntity.status(removed ? 204 : 404).build();
        }

        @GetMapping("/api/admin/stats")
        Map<String, Object> stats(HttpServletRequest request) {
            AccessToken token = caller(request, "admin");
            if (!token.roles().contains("admin")) {
                throw new Forbidden("The admin role is required.");
            }
            int total = notes.values().stream().mapToInt(List::size).sum();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("accounts_with_notes", notes.size());
            out.put("notes", total);
            out.put("unstable_calls", unstableCalls.get());
            return out;
        }

        /** An endpoint that can be told to fail, so the gateway's circuit breaker can be watched working. */
        @GetMapping("/api/unstable")
        ResponseEntity<Map<String, Object>> unstable(HttpServletRequest request) {
            caller(request, "notes:read");
            long call = unstableCalls.incrementAndGet();
            if (broken.get()) {
                return ResponseEntity.status(500).body(Map.of("error", "service_failure", "call", call));
            }
            return ResponseEntity.ok(Map.of("ok", true, "call", call));
        }

        @PostMapping("/api/control/unstable")
        Map<String, Object> control(HttpServletRequest request, @RequestBody Mode mode) {
            caller(request, "notes:read");
            broken.set(mode.broken());
            return Map.of("broken", mode.broken(), "calls", unstableCalls.get());
        }

        private List<Note> notesOf(String subject) {
            return notes.computeIfAbsent(subject, owner -> {
                List<Note> starter = new ArrayList<>();
                starter.add(new Note(UUID.randomUUID().toString(), "This note belongs to the signed-in account. Only its owner can read it.", System.currentTimeMillis()));
                return starter;
            });
        }

        /** Verifies the token again and checks the scope, whatever the gateway already did. */
        private AccessToken caller(HttpServletRequest request, String scope) {
            String header = request.getHeader("Authorization");
            int space = header == null ? -1 : header.indexOf(' ');
            if (space <= 0) {
                throw new TokenException("no_token", "No access token was sent.");
            }
            AccessToken token = verifier.verify(header.substring(space + 1).trim());
            if (!token.scopes().contains(scope)) {
                throw new Forbidden("The " + scope + " scope is required.");
            }
            return token;
        }

        @ExceptionHandler(TokenException.class)
        ResponseEntity<Map<String, Object>> unauthenticated(TokenException e) {
            return ResponseEntity.status(401).body(error("invalid_token", e.getMessage()));
        }

        @ExceptionHandler(Forbidden.class)
        ResponseEntity<Map<String, Object>> forbidden(Forbidden e) {
            return ResponseEntity.status(403).body(error("insufficient_scope", e.getMessage()));
        }

        @ExceptionHandler(BadRequest.class)
        ResponseEntity<Map<String, Object>> bad(BadRequest e) {
            return ResponseEntity.status(400).body(error("invalid_request", e.getMessage()));
        }

        private static Map<String, Object> error(String code, String message) {
            return Map.of("error", code, "error_description", message, "stopped_at", "service");
        }
    }
}
