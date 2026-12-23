package dev.gatehouse.gateway;

import dev.gatehouse.core.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;

/**
 * Asks the authorization server whether a token is still active (RFC 7662).
 *
 * <p>A signed token can be verified with no network call, which is fast, but it stays valid until
 * it expires even if it was revoked a second ago. Routes marked {@code introspect: true} pay for
 * one extra call per request to close that gap. Most routes do not need to.
 */
public class Introspector {
    public enum Result { ACTIVE, INACTIVE, UNREACHABLE }

    private final URI endpoint;
    private final String authorization;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

    public Introspector(String authServer, String clientId, String clientSecret) {
        this.endpoint = URI.create(authServer + "/oauth2/introspect");
        String pair = URLEncoder.encode(clientId, StandardCharsets.UTF_8) + ":" + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);
        this.authorization = "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
    }

    public Result check(String token) {
        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .timeout(Duration.ofSeconds(3))
                .header("Authorization", authorization)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("token=" + URLEncoder.encode(token, StandardCharsets.UTF_8)))
                .build();
        try {
            HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                return Result.UNREACHABLE;
            }
            return Boolean.TRUE.equals(Json.parseObject(response.body()).get("active")) ? Result.ACTIVE : Result.INACTIVE;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.UNREACHABLE;
        } catch (Exception e) {
            return Result.UNREACHABLE;
        }
    }
}
