package dev.gatehouse.gateway;

import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.Json;
import dev.gatehouse.core.RequestAuthenticator;
import dev.gatehouse.core.TokenException;
import dev.gatehouse.gateway.DecisionLog.Decision;
import dev.gatehouse.gateway.GatewayProperties.Route;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The gateway's request pipeline. Every request to a routed path goes through these steps, in
 * this order, and stops at the first one that refuses it:
 *
 * <ol>
 *   <li>the path must be unambiguous and must match a route;</li>
 *   <li>the caller's address must be within a coarse rate limit;</li>
 *   <li>on a protected route, the access token and its proof must verify;</li>
 *   <li>the token must carry the scopes and roles the route requires;</li>
 *   <li>on a sensitive route, the authorization server must confirm the token is not revoked;</li>
 *   <li>the caller must be within the route's rate limit;</li>
 *   <li>the route's circuit must not be open;</li>
 *   <li>the request is forwarded, with identity headers the service can rely on.</li>
 * </ol>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class GatewayFilter extends OncePerRequestFilter {
    private static final int MAX_BODY_BYTES = 1024 * 1024;
    /** Headers that describe one network hop and must not be passed along (RFC 9110 section 7.6.1). */
    private static final Set<String> HOP_BY_HOP = Set.of("connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
            "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length", "expect");
    private static final String SITE_POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            + "font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    /** A refusal: the HTTP status, the OAuth error name, a specific reason code and a sentence for people. */
    private static final class Refusal extends RuntimeException {
        final int status;
        final String error;
        final String reason;
        final long retryAfter;

        Refusal(int status, String error, String reason, String message, long retryAfter) {
            super(message);
            this.status = status;
            this.error = error;
            this.reason = reason;
            this.retryAfter = retryAfter;
        }
    }

    private final GatewayProperties properties;
    private final RouteTable routes;
    private final RequestAuthenticator authenticator;
    private final Introspector introspector;
    private final RateLimiter limiter;
    private final DecisionLog log;
    private final Clock clock;
    private final Map<String, CircuitBreaker> breakers = new ConcurrentHashMap<>();
    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(2))
            .build();

    GatewayFilter(GatewayProperties properties, RouteTable routes, RequestAuthenticator authenticator, Introspector introspector,
                  RateLimiter limiter, DecisionLog log, Clock clock) {
        this.properties = properties;
        this.routes = routes;
        this.authenticator = authenticator;
        this.introspector = introspector;
        this.limiter = limiter;
        this.log = log;
        this.clock = clock;
    }

    public CircuitBreaker breaker(String routeId) {
        return breakers.computeIfAbsent(routeId,
                id -> new CircuitBreaker(clock, properties.breakerFailures(), properties.breakerOpenSeconds() * 1000L));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        RouteTable.Match match = routes.match(request.getMethod(), path);
        if (match.kind() == RouteTable.Kind.NO_ROUTE && !path.startsWith("/api/")) {
            // Not a routed path: this is the website or one of the gateway's own lab endpoints.
            siteHeaders(response);
            chain.doFilter(request, response);
            return;
        }

        String requestId = UUID.randomUUID().toString();
        long started = System.nanoTime();
        response.setHeader("X-Request-Id", requestId);
        Route route = match.route();
        String who = "anonymous";
        boolean reachedService = false;
        int status;
        String outcome;
        try {
            switch (match.kind()) {
                case BAD_PATH -> throw new Refusal(400, "invalid_request", "bad_path",
                        "The path contains characters or segments the gateway does not forward.", 0);
                case NO_ROUTE -> throw new Refusal(404, "not_found", "no_route", "No route matches this path.", 0);
                case METHOD_NOT_ALLOWED -> throw new Refusal(405, "method_not_allowed", "method_not_allowed",
                        "This path does not accept " + request.getMethod() + ".", 0);
                default -> { }
            }
            limit("address|" + request.getRemoteAddr(), properties.addressBurst(), properties.addressPerSecond(), "The address is sending requests too fast.");

            AccessToken token = null;
            if (!route.open()) {
                token = authenticate(request, path);
                who = shorten(token.subject());
                authorize(route, token, request);
            }
            String caller = token != null ? token.subject() + "|" + token.clientId() : request.getRemoteAddr();
            limit(route.id() + "|" + caller, route.burst(), route.perSecond(), "The rate limit for this route was reached.");

            byte[] body = readBody(request);
            CircuitBreaker breaker = breaker(route.id());
            if (!breaker.allow()) {
                throw new Refusal(503, "temporarily_unavailable", "circuit_open",
                        "The service behind this route keeps failing, so the gateway has stopped calling it for a moment.",
                        breaker.retryAfterSeconds());
            }
            reachedService = true;
            HttpResponse<InputStream> answer = null;
            try {
                answer = forward(request, body, route, token, requestId);
            } finally {
                // Whatever happened, the circuit hears about it, so a half-open trial can never be left hanging.
                breaker.record(answer != null && answer.statusCode() < 500);
            }
            status = answer.statusCode();
            outcome = status >= 500 ? "service_error" : "allowed";
            relay(answer, response);
        } catch (Refusal refusal) {
            status = refusal.status;
            outcome = refusal.reason;
            refuse(response, refusal, requestId, reachedService);
        }
        log.record(new Decision(clock.millis(), requestId.substring(0, 8), request.getMethod(), path,
                route == null ? "-" : route.id(), status, outcome, who, reachedService, (System.nanoTime() - started) / 1_000_000));
    }

    private AccessToken authenticate(HttpServletRequest request, String path) {
        try {
            return authenticator.authenticate(request.getHeader("Authorization"), Collections.list(request.getHeaders("DPoP")),
                    request.getMethod(), properties.publicUrl() + path);
        } catch (TokenException e) {
            throw new Refusal(e.code().equals("busy") ? 503 : 401, "invalid_token", e.code(), e.getMessage(), 0);
        }
    }

    private void authorize(Route route, AccessToken token, HttpServletRequest request) {
        if (!token.hasScopes(route.scopes())) {
            throw new Refusal(403, "insufficient_scope", "insufficient_scope",
                    "The token is valid, but it was not granted the scope this route needs: " + String.join(" ", route.scopes()) + ".", 0);
        }
        if (!token.hasRoles(route.roles())) {
            throw new Refusal(403, "insufficient_scope", "insufficient_role",
                    "The token is valid, but the account does not have the role this route needs: " + String.join(" ", route.roles()) + ".", 0);
        }
        if (route.introspect()) {
            String header = request.getHeader("Authorization");
            Introspector.Result result = introspector.check(header.substring(header.indexOf(' ') + 1).trim());
            if (result == Introspector.Result.UNREACHABLE) {
                // Fail closed: if revocation cannot be checked, a sensitive route does not guess.
                throw new Refusal(503, "temporarily_unavailable", "introspection_unavailable",
                        "The authorization server could not be asked whether this token is still valid.", 5);
            }
            if (result == Introspector.Result.INACTIVE) {
                throw new Refusal(401, "invalid_token", "revoked", "The token has been revoked.", 0);
            }
        }
    }

    private void limit(String key, int burst, double perSecond, String message) {
        RateLimiter.Decision decision = limiter.tryAcquire(key, burst, perSecond);
        if (!decision.allowed()) {
            throw new Refusal(429, "rate_limited", "rate_limited", message, decision.retryAfterSeconds());
        }
    }

    private HttpResponse<InputStream> forward(HttpServletRequest request, byte[] body, Route route, AccessToken token, String requestId) {
        String query = request.getQueryString();
        HttpRequest.Builder upstream = HttpRequest.newBuilder(URI.create(route.upstream() + request.getRequestURI() + (query == null ? "" : "?" + query)))
                .timeout(Duration.ofSeconds(properties.upstreamTimeoutSeconds()))
                .method(request.getMethod(), body.length == 0 ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));

        Set<String> dropped = new HashSet<>(HOP_BY_HOP);
        for (String named : Collections.list(request.getHeaders("Connection"))) {
            for (String name : named.split(",")) {
                dropped.add(name.trim().toLowerCase(Locale.ROOT));
            }
        }
        for (String name : Collections.list(request.getHeaderNames())) {
            String lower = name.toLowerCase(Locale.ROOT);
            // Identity and forwarding headers are set below from verified facts. A caller's own copies are discarded.
            if (dropped.contains(lower) || lower.startsWith("x-auth-") || lower.startsWith("x-forwarded-") || lower.equals("x-request-id")
                    || lower.equals("forwarded") || (lower.equals("cookie") && !route.open())) {
                continue;
            }
            for (String value : Collections.list(request.getHeaders(name))) {
                upstream.header(name, value);
            }
        }
        URI publicUri = URI.create(properties.publicUrl());
        upstream.header("X-Request-Id", requestId);
        upstream.header("X-Forwarded-For", request.getRemoteAddr());
        upstream.header("X-Forwarded-Proto", publicUri.getScheme());
        upstream.header("X-Forwarded-Host", publicUri.getAuthority());
        if (token != null) {
            upstream.header("X-Auth-Subject", token.subject());
            upstream.header("X-Auth-Client", token.clientId());
            upstream.header("X-Auth-Scopes", String.join(" ", token.scopes()));
        }

        try {
            return http.send(upstream.build(), HttpResponse.BodyHandlers.ofInputStream());
        } catch (HttpTimeoutException e) {
            throw new Refusal(504, "upstream_timeout", "service_timeout", "The service did not answer in time.", 0);
        } catch (IOException e) {
            throw new Refusal(502, "bad_gateway", "service_unreachable", "The service could not be reached.", 0);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Refusal(502, "bad_gateway", "service_unreachable", "The request was interrupted.", 0);
        }
    }

    private static void relay(HttpResponse<InputStream> answer, HttpServletResponse response) throws IOException {
        response.setStatus(answer.statusCode());
        answer.headers().map().forEach((name, values) -> {
            String lower = name.toLowerCase(Locale.ROOT);
            if (!HOP_BY_HOP.contains(lower) && !lower.startsWith(":") && !lower.equals("x-request-id")) {
                values.forEach(value -> response.addHeader(name, value));
            }
        });
        if (!response.containsHeader("X-Content-Type-Options")) {
            response.setHeader("X-Content-Type-Options", "nosniff");
        }
        try (InputStream in = answer.body()) {
            in.transferTo(response.getOutputStream());
        }
    }

    private static byte[] readBody(HttpServletRequest request) throws IOException {
        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            throw new Refusal(413, "invalid_request", "body_too_large", "The request body is larger than the gateway accepts.", 0);
        }
        byte[] body = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            throw new Refusal(413, "invalid_request", "body_too_large", "The request body is larger than the gateway accepts.", 0);
        }
        return body;
    }

    private void refuse(HttpServletResponse response, Refusal refusal, String requestId, boolean reachedService) throws IOException {
        response.setStatus(refusal.status);
        response.setContentType("application/json");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Content-Type-Options", "nosniff");
        if (refusal.status == 401) {
            // RFC 6750 and RFC 9449: tell the client which schemes work and what went wrong.
            response.addHeader("WWW-Authenticate", "DPoP algs=\"ES256\", error=\"invalid_token\", error_description=\"" + headerSafe(refusal.getMessage()) + "\"");
            response.addHeader("WWW-Authenticate", "Bearer error=\"invalid_token\"");
        } else if (refusal.status == 403) {
            response.addHeader("WWW-Authenticate", "DPoP algs=\"ES256\", error=\"insufficient_scope\"");
        }
        if (refusal.retryAfter > 0) {
            response.setHeader("Retry-After", Long.toString(refusal.retryAfter));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", refusal.error);
        body.put("error_description", refusal.getMessage());
        body.put("reason", refusal.reason);
        body.put("stopped_at", "gateway");
        body.put("reached_service", reachedService);
        body.put("request_id", requestId);
        response.getOutputStream().write(Json.write(body));
    }

    private static void siteHeaders(HttpServletResponse response) {
        response.setHeader("Content-Security-Policy", SITE_POLICY);
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        // The authorization code arrives in this site's URL, so the URL must never leak in a Referer header.
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    }

    private static String headerSafe(String text) {
        return text.replaceAll("[^\\x20-\\x7e]", "").replace("\"", "'").replace("\\", "");
    }

    private static String shorten(String subject) {
        return subject.length() <= 8 ? subject : subject.substring(0, 8);
    }

    static List<String> hopByHop() {
        return List.copyOf(HOP_BY_HOP);
    }
}
