package dev.gatehouse.stack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.gatehouse.core.B64;
import dev.gatehouse.core.EcKeys;
import dev.gatehouse.core.Json;
import dev.gatehouse.core.Jws;
import dev.gatehouse.stack.Harness.App;
import dev.gatehouse.stack.Harness.Reply;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What the gateway lets through to the service behind it, and what it stops. */
class GatewayEnforcementTest {
    private final Harness h = Harness.get();

    private static String reason(Reply reply) {
        return (String) reply.json().get("reason");
    }

    private Reply raw(String method, String path, Map<String, String> headers) {
        return h.send(method, h.base + path, headers, null);
    }

    // ---- the normal case

    @Test
    void aValidTokenWithItsProofReachesTheService() {
        App app = h.new App().signIn("asha", "notes:read notes:write");
        Reply list = app.call("GET", "/api/notes", null);
        assertEquals(200, list.status());
        assertEquals(app.claims().get("sub"), list.json().get("owner"));
        assertNotNull(list.header("x-request-id"));

        Reply created = app.call("POST", "/api/notes", "{\"text\":\"written through the gateway\"}");
        assertEquals(201, created.status());
        assertTrue(app.call("GET", "/api/notes", null).body().contains("written through the gateway"));
        assertEquals(204, app.call("DELETE", "/api/notes/" + created.json().get("id"), null).status());
    }

    @Test
    void eachPersonSeesOnlyTheirOwnNotes() {
        App asha = h.new App().signIn("asha", "notes:read notes:write");
        App ravi = h.new App().signIn("ravi", "notes:read notes:write");
        String secret = "private-" + B64.random(6);
        Reply note = asha.call("POST", "/api/notes", "{\"text\":\"" + secret + "\"}");
        assertFalse(ravi.call("GET", "/api/notes", null).body().contains(secret));
        assertEquals(404, ravi.call("DELETE", "/api/notes/" + note.json().get("id"), null).status(), "another person's note cannot be deleted");
        assertTrue(asha.call("GET", "/api/notes", null).body().contains(secret));
    }

    @Test
    void aServiceTokenWithoutAKeyBindingWorksAsAPlainBearerToken() {
        Reply token = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)),
                Map.of("grant_type", "client_credentials", "scope", "notes:read"));
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "Bearer " + token.json().get("access_token")));
        assertEquals(200, reply.status());
        assertEquals("reports-service", reply.json().get("owner"));
    }

    // ---- no token, or a token that is not real

    @Test
    void noTokenIsStoppedAtTheGateway() {
        Reply reply = raw("GET", "/api/notes", Map.of());
        assertEquals(401, reply.status());
        assertEquals("no_token", reason(reply));
        assertEquals("gateway", reply.json().get("stopped_at"));
        assertEquals(false, reply.json().get("reached_service"));
        assertTrue(reply.headers().get("www-authenticate").get(0).startsWith("DPoP"));
    }

    @Test
    void aTokenWithAnEditedScopeFailsItsSignature() {
        App app = h.new App().signIn("asha", "notes:read");
        String[] parts = app.accessToken.split("\\.");
        Map<String, Object> claims = new LinkedHashMap<>(Jws.parse(app.accessToken).claims());
        claims.put("scope", "notes:read notes:write admin");
        claims.put("roles", List.of("admin"));
        app.accessToken = parts[0] + "." + B64.encode(Json.write(claims)) + "." + parts[2];
        Reply reply = app.call("GET", "/api/admin/stats", null);
        assertEquals(401, reply.status());
        assertEquals("bad_signature", reason(reply));
    }

    @Test
    void anUnsignedTokenIsRefused() {
        App app = h.new App().signIn("asha", "notes:read");
        String header = B64.encode("{\"alg\":\"none\",\"typ\":\"at+jwt\"}".getBytes(StandardCharsets.UTF_8));
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "Bearer " + header + "." + app.accessToken.split("\\.")[1] + "."));
        assertEquals(401, reply.status());
        assertEquals("bad_algorithm", reason(reply));
    }

    @Test
    void aTokenSignedBySomeoneElseUsingTheRealKeyIdIsRefused() {
        App app = h.new App().signIn("asha", "notes:read");
        Jws.Parsed real = Jws.parse(app.accessToken);
        Map<String, Object> claims = new LinkedHashMap<>(real.claims());
        claims.remove("cnf");
        String forged = Jws.sign(real.header(), claims, EcKeys.generate().getPrivate());
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "Bearer " + forged));
        assertEquals(401, reply.status());
        assertEquals("bad_signature", reason(reply));
    }

    @Test
    void anIdTokenCannotBeUsedToCallTheApi() {
        App app = h.new App().signIn("asha", "openid notes:read");
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "Bearer " + app.idToken));
        assertEquals(401, reply.status());
        assertEquals("wrong_type", reason(reply));
    }

    @Test
    void aRefreshTokenCannotBeUsedToCallTheApi() {
        App app = h.new App().signIn("asha", "openid notes:read");
        assertEquals(401, raw("GET", "/api/notes", Map.of("Authorization", "Bearer " + app.refreshToken)).status());
    }

    // ---- a real token in the wrong hands

    @Test
    void aStolenTokenSentAsAPlainBearerTokenIsRefused() {
        App app = h.new App().signIn("asha", "notes:read");
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "Bearer " + app.accessToken));
        assertEquals(401, reply.status());
        assertEquals("dpop_missing", reason(reply));
    }

    @Test
    void aStolenTokenWithTheThiefsOwnProofIsRefused() {
        App app = h.new App().signIn("asha", "notes:read");
        App thief = h.new App();
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "DPoP " + app.accessToken,
                "DPoP", thief.proof("GET", h.base + "/api/notes", app.accessToken)));
        assertEquals(401, reply.status());
        assertEquals("dpop_wrong_key", reason(reply));
    }

    @Test
    void aCapturedRequestCannotBeReplayed() {
        App app = h.new App().signIn("asha", "notes:read");
        Map<String, String> captured = Map.of("Authorization", "DPoP " + app.accessToken, "DPoP", app.proof("GET", h.base + "/api/notes", app.accessToken));
        assertEquals(200, raw("GET", "/api/notes", captured).status());
        Reply replay = raw("GET", "/api/notes", captured);
        assertEquals(401, replay.status());
        assertEquals("dpop_replayed", reason(replay));
    }

    @Test
    void aProofCannotBeMovedToAnotherMethodOrPath() {
        App app = h.new App().signIn("asha", "notes:read notes:write");
        String forGet = app.proof("GET", h.base + "/api/notes", app.accessToken);
        Reply asDelete = raw("DELETE", "/api/notes/anything", Map.of("Authorization", "DPoP " + app.accessToken, "DPoP", forGet));
        assertEquals("dpop_wrong_request", reason(asDelete));
        String forNotes = app.proof("GET", h.base + "/api/notes", app.accessToken);
        Reply elsewhere = raw("GET", "/api/unstable", Map.of("Authorization", "DPoP " + app.accessToken, "DPoP", forNotes));
        assertEquals("dpop_wrong_request", reason(elsewhere));
    }

    @Test
    void aProofMadeForAnOlderTokenDoesNotCoverANewOne() {
        App app = h.new App().signIn("asha", "notes:read");
        String oldToken = app.accessToken;
        app.refresh();
        Reply reply = raw("GET", "/api/notes", Map.of("Authorization", "DPoP " + app.accessToken, "DPoP", app.proof("GET", h.base + "/api/notes", oldToken)));
        assertEquals("dpop_wrong_token", reason(reply));
    }

    @Test
    void anOldProofIsRefused() {
        App app = h.new App().signIn("asha", "notes:read");
        String stale = app.proofAt("GET", h.base + "/api/notes", app.accessToken, System.currentTimeMillis() / 1000 - 300, "stale");
        assertEquals("dpop_stale", reason(raw("GET", "/api/notes", Map.of("Authorization", "DPoP " + app.accessToken, "DPoP", stale))));
    }

    // ---- a real token that is not allowed to do this

    @Test
    void aTokenWithoutTheScopeIsRefusedAndNeverReachesTheService() {
        App app = h.new App().signIn("asha", "notes:read");
        Reply reply = app.call("POST", "/api/notes", "{\"text\":\"should not be saved\"}");
        assertEquals(403, reply.status());
        assertEquals("insufficient_scope", reason(reply));
        assertEquals(false, reply.json().get("reached_service"));
        assertFalse(app.call("GET", "/api/notes", null).body().contains("should not be saved"));
    }

    @Test
    void theAdminRouteNeedsTheAdminScopeAndTheAdminRole() {
        App user = h.new App().signIn("asha", "notes:read");
        assertEquals("insufficient_scope", reason(user.call("GET", "/api/admin/stats", null)));

        App adminWithoutScope = h.new App().signIn("admin", "notes:read");
        assertEquals("insufficient_scope", reason(adminWithoutScope.call("GET", "/api/admin/stats", null)));

        App admin = h.new App().signIn("admin", "notes:read admin");
        Reply ok = admin.call("GET", "/api/admin/stats", null);
        assertEquals(200, ok.status());
        assertTrue(ok.json().containsKey("notes"));
    }

    @Test
    void identityHeadersSentByTheCallerAreIgnored() {
        App asha = h.new App().signIn("asha", "notes:read");
        App ravi = h.new App().signIn("ravi", "notes:read");
        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "DPoP " + ravi.accessToken);
        headers.put("DPoP", ravi.proof("GET", h.base + "/api/notes", ravi.accessToken));
        headers.put("X-Auth-Subject", (String) asha.claims().get("sub"));
        headers.put("X-Auth-Scopes", "admin");
        headers.put("X-Forwarded-For", "10.0.0.1");
        Reply reply = raw("GET", "/api/notes", headers);
        assertEquals(200, reply.status());
        assertEquals(ravi.claims().get("sub"), reply.json().get("owner"));
    }

    // ---- revocation

    /** Shows the trade-off the design makes on purpose; see DESIGN.md. */
    @Test
    void aRevokedTokenIsStoppedAtOnceOnSensitiveRoutesAndAtExpiryOnOthers() {
        App admin = h.new App().signIn("admin", "notes:read admin");
        assertEquals(200, admin.call("GET", "/api/admin/stats", null).status());

        h.postForm("/oauth2/revoke", Map.of(), Map.of("client_id", "lab-spa", "token", admin.refreshToken));

        Reply sensitive = admin.call("GET", "/api/admin/stats", null);
        assertEquals(401, sensitive.status());
        assertEquals("revoked", reason(sensitive));
        assertEquals(200, admin.call("GET", "/api/notes", null).status(),
                "an ordinary route checks only the signature, so this token works until it expires a few minutes later");
    }

    // ---- paths

    @Test
    void pathsThatCouldBeReadTwoWaysAreNotForwarded() {
        App admin = h.new App().signIn("admin", "notes:read");
        for (String path : List.of("/api/notes/%2e%2e/admin/stats", "/api/notes/..%2fadmin/stats", "/api/notes//x",
                "/api/notes;v=1", "/api/notes/%252e%252e/admin/stats", "/api/notes/%5cadmin")) {
            Reply reply = raw("GET", path, Map.of("Authorization", "DPoP " + admin.accessToken,
                    "DPoP", admin.proof("GET", h.base + path, admin.accessToken)));
            assertEquals(400, reply.status(), path);
        }
    }

    @Test
    void unknownApiPathsAndWrongMethodsAreAnsweredByTheGateway() {
        Reply unknown = raw("GET", "/api/secret-backdoor", Map.of());
        assertEquals(404, unknown.status());
        assertEquals("no_route", reason(unknown));
        Reply method = raw("PUT", "/api/notes", Map.of());
        assertEquals(405, method.status());
        assertEquals("method_not_allowed", reason(method));
    }

    @Test
    void anOversizedBodyIsRefusedBeforeItIsForwarded() {
        App app = h.new App().signIn("asha", "notes:write");
        Reply reply = app.call("POST", "/api/notes", "{\"text\":\"" + "x".repeat(1_100_000) + "\"}");
        assertEquals(413, reply.status());
        assertEquals(false, reply.json().get("reached_service"));
    }

    // ---- protecting the service

    @Test
    void aFloodFromOneCallerIsLimitedAndOtherCallersAreNotAffected() {
        App flooder = h.new App().signIn("ravi", "notes:read");
        int allowed = 0;
        int limited = 0;
        Reply lastLimited = null;
        for (int i = 0; i < 40; i++) {
            Reply reply = flooder.call("POST", "/api/control/unstable", "{\"broken\":false}");
            if (reply.status() == 200) {
                allowed++;
            } else if (reply.status() == 429) {
                limited++;
                lastLimited = reply;
            }
        }
        assertTrue(allowed >= 10 && allowed <= 20, "the burst is 10, plus a few refilled while the test ran: " + allowed);
        assertTrue(limited >= 20, "the rest are refused: " + limited);
        assertNotNull(lastLimited.header("retry-after"));
        assertEquals(false, lastLimited.json().get("reached_service"));

        App other = h.new App().signIn("asha", "notes:read");
        assertEquals(200, other.call("POST", "/api/control/unstable", "{\"broken\":false}").status());
    }

    @Test
    void aFailingServiceIsCutOffAndThenTriedAgain() throws Exception {
        App app = h.new App().signIn("asha", "notes:read");
        assertEquals(200, app.call("GET", "/api/unstable", null).status());
        app.call("POST", "/api/control/unstable", "{\"broken\":true}");
        try {
            for (int i = 0; i < 5; i++) {
                assertEquals(500, app.call("GET", "/api/unstable", null).status(), "failure " + (i + 1) + " still reaches the service");
            }
            Reply open = app.call("GET", "/api/unstable", null);
            assertEquals(503, open.status());
            assertEquals("circuit_open", reason(open));
            assertEquals(false, open.json().get("reached_service"));
            assertNotNull(open.header("retry-after"));
            assertEquals(200, app.call("GET", "/api/notes", null).status(), "other routes keep working");

            Thread.sleep(1200);
            assertEquals(500, app.call("GET", "/api/unstable", null).status(), "one trial request is let through");
            assertEquals("circuit_open", reason(app.call("GET", "/api/unstable", null)), "the trial failed, so the circuit opens again");
        } finally {
            app.call("POST", "/api/control/unstable", "{\"broken\":false}");
        }
        Thread.sleep(1200);
        assertEquals(200, app.call("GET", "/api/unstable", null).status(), "the trial succeeds and the circuit closes");
        assertEquals(200, app.call("GET", "/api/unstable", null).status());
    }

    // ---- key rotation

    @Test
    void rotatingTheSigningKeyBreaksNeitherOldTokensNorNewOnes() {
        App admin = h.new App().signIn("admin", "openid notes:read admin");
        App before = h.new App().signIn("asha", "notes:read");
        String oldKey = (String) Jws.parse(before.accessToken).header().get("kid");

        String url = h.base + "/oauth2/admin/keys/rotate";
        Reply rotated = h.send("POST", url, Map.of("Authorization", "DPoP " + admin.accessToken, "DPoP", admin.proof("POST", url, admin.accessToken)), null);
        assertEquals(200, rotated.status());
        assertNotEquals(oldKey, rotated.json().get("active_key"));

        App after = h.new App().signIn("asha", "notes:read");
        assertEquals(rotated.json().get("active_key"), Jws.parse(after.accessToken).header().get("kid"));
        assertEquals(200, before.call("GET", "/api/notes", null).status(), "a token signed by the retired key still verifies");
        assertEquals(200, after.call("GET", "/api/notes", null).status(), "the new key was published in advance, so it is already known");
    }

    @Test
    void onlyAnAdminCanRotateKeysOrReadTheAuditLog() {
        App user = h.new App().signIn("asha", "openid notes:read");
        String rotate = h.base + "/oauth2/admin/keys/rotate";
        assertEquals(403, h.send("POST", rotate, Map.of("Authorization", "DPoP " + user.accessToken, "DPoP", user.proof("POST", rotate, user.accessToken)), null).status());
        assertEquals(401, h.send("POST", rotate, Map.of(), null).status());

        App admin = h.new App().signIn("admin", "openid admin");
        String audit = h.base + "/oauth2/admin/audit";
        Reply log = h.send("GET", audit, Map.of("Authorization", "DPoP " + admin.accessToken, "DPoP", admin.proof("GET", audit, admin.accessToken)), null);
        assertEquals(200, log.status());
        assertTrue(log.body().contains("tokens_issued"));
        assertFalse(log.body().contains(admin.accessToken), "the audit log never contains a token");
    }
}
