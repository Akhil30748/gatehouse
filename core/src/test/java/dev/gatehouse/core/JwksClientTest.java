package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class JwksClientTest {
    private final TestClock clock = new TestClock(1_700_000_000);
    private final List<Map<String, Object>> published = new CopyOnWriteArrayList<>();
    private HttpServer server;
    private JwksClient client;
    private volatile int status = 200;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks", exchange -> {
            byte[] body = Json.write(Map.of("keys", new ArrayList<>(published)));
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        client = new JwksClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/jwks"), clock, Duration.ofSeconds(10));
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void publish(String kid) {
        Map<String, Object> jwk = new HashMap<>(EcKeys.toJwk((ECPublicKey) EcKeys.generate().getPublic()));
        jwk.put("kid", kid);
        published.add(jwk);
    }

    @Test
    void keysAreFetchedOnceAndThenServedFromTheCache() {
        publish("k1");
        assertNotNull(client.find("k1"));
        assertNotNull(client.find("k1"));
        assertNotNull(client.find("k1"));
        assertEquals(1, client.fetchCount());
    }

    @Test
    void madeUpKeyIdsCannotForceAFetchEveryTime() {
        publish("k1");
        assertNotNull(client.find("k1"));
        for (int i = 0; i < 500; i++) {
            assertNull(client.find("made-up-" + i));
        }
        assertEquals(1, client.fetchCount());
    }

    @Test
    void aRotatedKeyIsPickedUpAfterTheInterval() {
        publish("k1");
        assertNotNull(client.find("k1"));
        publish("k2");
        assertNull(client.find("k2"));
        clock.advanceSeconds(11);
        assertNotNull(client.find("k2"));
        assertNotNull(client.find("k1"));
        assertEquals(2, client.fetchCount());
    }

    @Test
    void cachedKeysSurviveAnAuthorizationServerOutage() {
        publish("k1");
        assertNotNull(client.find("k1"));
        status = 503;
        clock.advanceSeconds(60);
        assertNull(client.find("unknown"));
        assertNotNull(client.find("k1"));
    }

    @Test
    void unusableKeysAreSkippedWithoutLosingTheOthers() {
        publish("good");
        published.add(Map.of("kid", "rsa", "kty", "RSA", "n", "AQAB", "e", "AQAB"));
        assertNotNull(client.find("good"));
        assertNull(client.find("rsa"));
    }
}
