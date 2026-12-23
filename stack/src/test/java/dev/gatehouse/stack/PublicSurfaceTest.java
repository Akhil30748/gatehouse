package dev.gatehouse.stack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.gatehouse.core.EcKeys;
import dev.gatehouse.core.Jws;
import dev.gatehouse.stack.Harness.App;
import dev.gatehouse.stack.Harness.Reply;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What anyone on the internet can see without signing in. */
class PublicSurfaceTest {
    private final Harness h = Harness.get();

    @Test
    void discoveryDescribesTheServerAtItsPublicAddress() {
        Map<String, Object> doc = h.get("/.well-known/oauth-authorization-server").json();
        assertEquals(h.base, doc.get("issuer"));
        assertEquals(h.base + "/oauth2/token", doc.get("token_endpoint"));
        assertEquals(h.base + "/oauth2/jwks", doc.get("jwks_uri"));
        assertEquals(List.of("code"), doc.get("response_types_supported"));
        assertEquals(List.of("S256"), doc.get("code_challenge_methods_supported"));
        assertEquals(List.of("ES256"), doc.get("dpop_signing_alg_values_supported"));
        assertEquals(doc, h.get("/.well-known/openid-configuration").json());
    }

    @Test
    @SuppressWarnings("unchecked")
    void thePublishedKeysVerifyRealTokensAndContainNoPrivateParts() {
        List<Map<String, Object>> keys = (List<Map<String, Object>>) h.get("/oauth2/jwks").json().get("keys");
        assertTrue(keys.size() >= 2, "the signing key and the standby are both published");
        for (Map<String, Object> key : keys) {
            assertFalse(key.containsKey("d"), "no private key material");
            assertEquals("ES256", key.get("alg"));
            assertEquals(EcKeys.thumbprint(key), key.get("kid"), "a key id is the key's own thumbprint");
        }
        App app = h.new App().signIn("asha", "notes:read");
        Jws.Parsed token = Jws.parse(app.accessToken);
        Map<String, Object> signer = keys.stream().filter(key -> key.get("kid").equals(token.header().get("kid"))).findFirst().orElseThrow();
        assertTrue(Jws.verify(token, EcKeys.fromJwk(signer)));
    }

    @Test
    void theWebsiteIsServedWithAStrictContentPolicy() {
        Reply page = h.get("/index.html");
        assertEquals(200, page.status());
        String policy = page.header("content-security-policy");
        assertTrue(policy.contains("default-src 'none'") && policy.contains("script-src 'self'") && policy.contains("frame-ancestors 'none'"));
        assertFalse(policy.contains("unsafe-inline"));
        assertEquals("nosniff", page.header("x-content-type-options"));
        assertEquals("no-referrer", page.header("referrer-policy"), "the page that receives the authorization code must not leak its URL");
    }

    @Test
    void theGatewayDoesNotServeFilesOutsideTheWebsite() {
        for (String path : List.of("/gateway.yml", "/../gateway.yml", "/WEB-INF/web.xml", "/.env", "/actuator/env")) {
            assertTrue(h.get(path).status() >= 400, path);
        }
    }

    @Test
    void theLabFeedShowsDecisionsButNeverTokens() {
        App app = h.new App().signIn("asha", "notes:read");
        h.send("GET", h.base + "/api/notes", Map.of("Authorization", "Bearer " + app.accessToken), null);
        Reply status = h.get("/gateway/status");
        assertEquals(200, status.status());
        assertTrue(status.body().contains("dpop_missing"));
        assertTrue(status.body().contains("\"circuit\":\"CLOSED\""));
        assertFalse(status.body().contains(app.accessToken));
        assertFalse(status.body().contains(app.accessToken.split("\\.")[2]));
        assertFalse(status.body().contains("test-gateway-secret"));
    }

    @Test
    void errorAnswersDoNotRevealInternals() {
        Reply reply = h.send("GET", h.base + "/api/notes", Map.of("Authorization", "Bearer x.y.z"), null);
        assertEquals(401, reply.status());
        assertFalse(reply.body().contains("Exception"));
        assertFalse(reply.body().contains("dev.gatehouse"));
        assertNotNull(reply.json().get("request_id"));
    }

    @Test
    void theServicesBehindTheGatewayStillCheckTokensThemselves() {
        // Going around the gateway, straight to the authorization server's protected endpoint, gains nothing.
        Reply direct = h.send("GET", h.authDirect + "/oauth2/userinfo", Map.of(), null);
        assertEquals(401, direct.status());
    }
}
