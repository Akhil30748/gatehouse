package dev.gatehouse.core;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Fetches and caches the authorization server's public keys (its JWKS document).
 *
 * <p>When a token names a key that is not cached, the keys are fetched again, because the
 * authorization server may have rotated. That refetch is limited to once per interval, so
 * a flood of tokens with made-up key ids cannot be turned into a flood of requests upstream.
 */
public final class JwksClient implements TokenVerifier.KeyLookup {
    private final URI jwksUri;
    private final HttpClient http;
    private final Clock clock;
    private final long minRefetchMillis;
    private final ReentrantLock fetchLock = new ReentrantLock();

    private volatile Map<String, PublicKey> keys = Map.of();
    private volatile long lastFetchMillis = Long.MIN_VALUE / 2;
    private volatile long fetches;

    public JwksClient(URI jwksUri, Clock clock, Duration minRefetchInterval) {
        this.jwksUri = jwksUri;
        this.clock = clock;
        this.minRefetchMillis = minRefetchInterval.toMillis();
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    }

    @Override
    public PublicKey find(String keyId) {
        PublicKey key = keys.get(keyId);
        if (key != null) {
            return key;
        }
        refetchIfAllowed();
        return keys.get(keyId);
    }

    /** How many times the key set has been downloaded. Exposed so tests can prove the refetch limit holds. */
    public long fetchCount() {
        return fetches;
    }

    private void refetchIfAllowed() {
        fetchLock.lock();
        try {
            long now = clock.millis();
            if (now - lastFetchMillis < minRefetchMillis) {
                return;
            }
            lastFetchMillis = now;
            fetches++;
            HttpRequest request = HttpRequest.newBuilder(jwksUri).timeout(Duration.ofSeconds(5)).GET().build();
            HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                return;
            }
            Map<String, PublicKey> fresh = new HashMap<>();
            if (Json.parseObject(response.body()).get("keys") instanceof List<?> list) {
                for (Object entry : list) {
                    if (entry instanceof Map<?, ?> raw && raw.get("kid") instanceof String kid) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> jwk = (Map<String, Object>) raw;
                        try {
                            fresh.put(kid, EcKeys.fromJwk(jwk));
                        } catch (TokenException ignored) {
                            // A key this verifier cannot use is skipped; the others still work.
                        }
                    }
                }
            }
            if (!fresh.isEmpty()) {
                keys = Map.copyOf(fresh);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            // Keep serving with the keys already cached. Unknown key ids stay rejected.
        } finally {
            fetchLock.unlock();
        }
    }
}
