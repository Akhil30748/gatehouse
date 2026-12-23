package dev.gatehouse.stack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.gatehouse.core.B64;
import dev.gatehouse.core.Jws;
import dev.gatehouse.stack.Harness.App;
import dev.gatehouse.stack.Harness.Browser;
import dev.gatehouse.stack.Harness.Reply;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

/** Swapping codes and refresh tokens for access tokens, and the ways that can be abused. */
class TokenEndpointTest {
    private final Harness h = Harness.get();

    private String freshCode(App app, Browser browser) {
        return browser.authorize(app, "asha", "openid notes:read notes:write").redirect().get("code");
    }

    private static String error(Reply reply) {
        return (String) reply.json().get("error");
    }

    // ---- authorization codes

    @Test
    void aCodeWorksExactlyOnceAndASecondUseRevokesWhatTheFirstIssued() {
        App app = h.new App();
        Browser browser = h.new Browser();
        String code = freshCode(app, browser);
        assertEquals(200, app.redeem(code, browser.verifier).status());
        String firstRefresh = app.refreshToken;

        Reply replay = app.redeem(code, browser.verifier);
        assertEquals(400, replay.status());
        assertEquals("invalid_grant", error(replay));

        app.refreshToken = firstRefresh;
        assertEquals("invalid_grant", error(app.refresh()), "tokens from the replayed code are revoked");
    }

    @Test
    void onlyOneOfManySimultaneousRedemptionsWins() throws Exception {
        App app = h.new App();
        Browser browser = h.new Browser();
        String code = freshCode(app, browser);
        List<Callable<Integer>> attempts = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            attempts.add(() -> h.postForm("/oauth2/token", Map.of("DPoP", app.proof("POST", h.base + "/oauth2/token", null)),
                    Map.of("grant_type", "authorization_code", "client_id", "lab-spa", "code", code,
                            "redirect_uri", h.redirectUri, "code_verifier", browser.verifier)).status());
        }
        int winners = 0;
        try (ExecutorService pool = Executors.newFixedThreadPool(12)) {
            for (Future<Integer> result : pool.invokeAll(attempts)) {
                if (result.get() == 200) {
                    winners++;
                }
            }
        }
        assertEquals(1, winners);
    }

    @Test
    void aStolenCodeIsUselessWithoutThePkceVerifier() {
        App app = h.new App();
        Browser browser = h.new Browser();
        String code = freshCode(app, browser);
        App thief = h.new App();
        assertEquals("invalid_grant", error(thief.redeem(code, B64.random(48))));
        assertEquals("invalid_request", error(thief.token(Map.of("grant_type", "authorization_code", "client_id", "lab-spa",
                "code", code, "redirect_uri", h.redirectUri))));
        assertEquals(200, app.redeem(code, browser.verifier).status(), "a failed guess does not burn the real client's code");
    }

    @Test
    void theRedirectAddressMustMatchTheOneUsedToStart() {
        App app = h.new App();
        Browser browser = h.new Browser();
        Reply reply = app.token(Map.of("grant_type", "authorization_code", "client_id", "lab-spa", "code", freshCode(app, browser),
                "redirect_uri", "https://evil.example/cb", "code_verifier", browser.verifier));
        assertEquals("invalid_grant", error(reply));
    }

    @Test
    void aCodeBelongsToTheClientItWasIssuedTo() {
        App app = h.new App();
        Browser browser = h.new Browser();
        Reply reply = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)),
                Map.of("grant_type", "authorization_code", "code", freshCode(app, browser), "redirect_uri", h.redirectUri, "code_verifier", browser.verifier));
        assertEquals(400, reply.status());
        assertEquals("unauthorized_client", error(reply));
    }

    @Test
    void aMadeUpCodeIsRefused() {
        assertEquals("invalid_grant", error(h.new App().redeem(B64.random(32), B64.random(48))));
    }

    @Test
    void thisClientMustProveItsKeyWhenAskingForTokens() {
        App app = h.new App();
        Browser browser = h.new Browser();
        String code = freshCode(app, browser);
        Map<String, String> form = Map.of("grant_type", "authorization_code", "client_id", "lab-spa", "code", code,
                "redirect_uri", h.redirectUri, "code_verifier", browser.verifier);
        assertEquals("invalid_dpop_proof", error(h.postForm("/oauth2/token", Map.of(), form)));
        String forAnotherUrl = app.proof("POST", h.base + "/oauth2/revoke", null);
        assertEquals("invalid_dpop_proof", error(h.postForm("/oauth2/token", Map.of("DPoP", forAnotherUrl), form)));
        String stale = app.proofAt("POST", h.base + "/oauth2/token", null, System.currentTimeMillis() / 1000 - 600, "old");
        assertEquals("invalid_dpop_proof", error(h.postForm("/oauth2/token", Map.of("DPoP", stale), form)));
        assertEquals(200, app.redeem(code, browser.verifier).status());
    }

    // ---- refresh tokens

    @Test
    void refreshingRotatesTheRefreshTokenAndKeepsTheSameSignIn() {
        App app = h.new App().signIn("asha", "openid notes:read");
        String firstAccess = app.accessToken;
        String firstRefresh = app.refreshToken;
        Object signIn = app.claims().get("sid");

        assertEquals(200, app.refresh().status());
        assertNotEquals(firstAccess, app.accessToken);
        assertNotEquals(firstRefresh, app.refreshToken);
        assertEquals(signIn, app.claims().get("sid"));
        assertNull(app.lastTokenResponse.get("id_token"));
        assertEquals(200, app.refresh().status());
    }

    /** The core of refresh token rotation: a used token coming back means a copy exists somewhere. */
    @Test
    void reusingAnOldRefreshTokenEndsTheWholeSignIn() {
        App app = h.new App().signIn("asha", "openid notes:read");
        String stolenCopy = app.refreshToken;
        assertEquals(200, app.refresh().status());
        String current = app.refreshToken;

        app.refreshToken = stolenCopy;
        Reply reuse = app.refresh();
        assertEquals("invalid_grant", error(reuse));
        assertTrue(reuse.json().get("error_description").toString().contains("already used"));

        app.refreshToken = current;
        assertEquals("invalid_grant", error(app.refresh()), "the newest token is revoked too, so neither holder keeps access");
    }

    @Test
    void onlyOneOfManySimultaneousRefreshesWins() throws Exception {
        App app = h.new App().signIn("asha", "openid notes:read");
        String token = app.refreshToken;
        List<Callable<Integer>> attempts = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            attempts.add(() -> h.postForm("/oauth2/token", Map.of("DPoP", app.proof("POST", h.base + "/oauth2/token", null)),
                    Map.of("grant_type", "refresh_token", "client_id", "lab-spa", "refresh_token", token)).status());
        }
        int winners = 0;
        try (ExecutorService pool = Executors.newFixedThreadPool(12)) {
            for (Future<Integer> result : pool.invokeAll(attempts)) {
                if (result.get() == 200) {
                    winners++;
                }
            }
        }
        assertEquals(1, winners);
    }

    @Test
    void aStolenRefreshTokenIsUselessWithoutTheClientsKey() {
        App app = h.new App().signIn("asha", "openid notes:read");
        App thief = h.new App();
        thief.refreshToken = app.refreshToken;
        Reply reply = thief.refresh();
        assertEquals(400, reply.status());
        assertEquals("invalid_dpop_proof", error(reply));
        assertEquals(200, app.refresh().status(), "the owner is not locked out by the thief's failed attempt");
    }

    @Test
    void aRefreshCanNarrowScopesButNeverWidenThem() {
        App app = h.new App().signIn("asha", "openid notes:read notes:write");
        Reply narrow = app.token(Map.of("grant_type", "refresh_token", "client_id", "lab-spa", "refresh_token", app.refreshToken, "scope", "notes:read"));
        assertEquals("notes:read", narrow.json().get("scope"));
        assertEquals("notes:read", app.claims().get("scope"));

        Reply wide = app.token(Map.of("grant_type", "refresh_token", "client_id", "lab-spa", "refresh_token", app.refreshToken, "scope", "notes:read admin"));
        assertEquals("invalid_scope", error(wide));
    }

    @Test
    void aMadeUpRefreshTokenIsRefused() {
        App app = h.new App();
        app.refreshToken = B64.random(32);
        assertEquals("invalid_grant", error(app.refresh()));
    }

    // ---- services signing in as themselves

    @Test
    void aServiceGetsATokenWithItsSecret() {
        Reply reply = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)),
                Map.of("grant_type", "client_credentials", "scope", "notes:read"));
        assertEquals(200, reply.status());
        assertEquals("Bearer", reply.json().get("token_type"));
        assertNull(reply.json().get("refresh_token"));
        Map<String, Object> claims = Jws.parse((String) reply.json().get("access_token")).claims();
        assertEquals("reports-service", claims.get("sub"));
        assertEquals(List.of("service"), claims.get("roles"));
        assertFalse(claims.containsKey("cnf"));
    }

    @Test
    void theSecretMayAlsoBeSentInTheBodyButNotInBothPlaces() {
        Map<String, String> form = Map.of("grant_type", "client_credentials", "client_id", "reports-service", "client_secret", Harness.REPORTS_SECRET);
        assertEquals(200, h.postForm("/oauth2/token", Map.of(), form).status());
        Reply both = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)), form);
        assertEquals("invalid_request", error(both));
    }

    @Test
    void aWrongSecretAndAnUnknownClientGetTheSameAnswer() {
        Reply wrong = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", "guess")), Map.of("grant_type", "client_credentials"));
        Reply unknown = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("nobody", "guess")), Map.of("grant_type", "client_credentials"));
        assertEquals(401, wrong.status());
        assertEquals(401, unknown.status());
        assertEquals(wrong.body(), unknown.body());
        assertNotNull(wrong.header("www-authenticate"));
    }

    @Test
    void aServiceCannotAskForScopesItIsNotRegisteredFor() {
        Reply reply = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)),
                Map.of("grant_type", "client_credentials", "scope", "notes:read admin"));
        assertEquals("invalid_scope", error(reply));
    }

    @Test
    void aBrowserAppCannotUseTheServiceGrant() {
        assertEquals("unauthorized_client", error(h.new App().token(Map.of("grant_type", "client_credentials", "client_id", "lab-spa"))));
    }

    @Test
    void aPublicClientMustNotSendASecret() {
        assertEquals(401, h.new App().token(Map.of("grant_type", "refresh_token", "client_id", "lab-spa", "client_secret", "x", "refresh_token", "y")).status());
    }

    // ---- malformed requests

    @Test
    void thePasswordGrantAndOtherGrantsAreNotOffered() {
        Reply reply = h.postForm("/oauth2/token", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)),
                Map.of("grant_type", "password", "username", "asha", "password", Harness.PASSWORD));
        assertEquals("unsupported_grant_type", error(reply));
    }

    @Test
    void parametersInTheUrlAreRefused() {
        Reply reply = h.postForm("/oauth2/token?grant_type=client_credentials",
                Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)), Map.of("scope", "notes:read"));
        assertEquals("invalid_request", error(reply));
    }

    @Test
    void aRepeatedParameterIsRefused() {
        Reply reply = h.send("POST", h.base + "/oauth2/token",
                Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET), "Content-Type", "application/x-www-form-urlencoded"),
                "grant_type=client_credentials&scope=notes%3Aread&scope=admin");
        assertEquals("invalid_request", error(reply));
    }

    @Test
    void theTokenEndpointOnlyAcceptsFormPosts() {
        assertEquals(400, h.get("/oauth2/token").status());
        Reply json = h.send("POST", h.base + "/oauth2/token", Map.of("Content-Type", "application/json"), "{\"grant_type\":\"client_credentials\"}");
        assertEquals(400, json.status());
    }

    // ---- revocation and introspection

    @Test
    void revokingARefreshTokenEndsTheSignIn() {
        App app = h.new App().signIn("asha", "openid notes:read");
        assertEquals(200, h.postForm("/oauth2/revoke", Map.of(), Map.of("client_id", "lab-spa", "token", app.refreshToken)).status());
        assertEquals("invalid_grant", error(app.refresh()));
    }

    @Test
    void revocationAnswersTheSameForARealAndAMadeUpToken() {
        Reply real = h.postForm("/oauth2/revoke", Map.of(), Map.of("client_id", "lab-spa", "token", h.new App().signIn("asha", "openid").refreshToken));
        Reply fake = h.postForm("/oauth2/revoke", Map.of(), Map.of("client_id", "lab-spa", "token", B64.random(32)));
        assertEquals(200, real.status());
        assertEquals(200, fake.status());
        assertEquals(real.body(), fake.body());
    }

    @Test
    void oneClientCannotRevokeAnothersTokens() {
        App app = h.new App().signIn("asha", "openid notes:read");
        h.postForm("/oauth2/revoke", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)), Map.of("token", app.refreshToken));
        assertEquals(200, app.refresh().status());
    }

    @Test
    void introspectionIsOnlyForTrustedServers() {
        App app = h.new App().signIn("asha", "openid notes:read");
        Reply asGateway = h.postForm("/oauth2/introspect", Map.of("Authorization", Harness.basic("gateway", "test-gateway-secret")), Map.of("token", app.accessToken));
        assertEquals(true, asGateway.json().get("active"));
        assertEquals("DPoP", asGateway.json().get("token_type"));

        assertEquals(403, h.postForm("/oauth2/introspect", Map.of(), Map.of("client_id", "lab-spa", "token", app.accessToken)).status());
        assertEquals(403, h.postForm("/oauth2/introspect", Map.of("Authorization", Harness.basic("reports-service", Harness.REPORTS_SECRET)),
                Map.of("token", app.accessToken)).status());
        assertEquals(401, h.postForm("/oauth2/introspect", Map.of("Authorization", Harness.basic("gateway", "wrong")), Map.of("token", app.accessToken)).status());
    }

    @Test
    void introspectionReportsRevokedAndForgedTokensAsInactiveWithoutSayingWhy() {
        App app = h.new App().signIn("asha", "openid notes:read");
        Map<String, String> gateway = Map.of("Authorization", Harness.basic("gateway", "test-gateway-secret"));
        h.postForm("/oauth2/revoke", Map.of(), Map.of("client_id", "lab-spa", "token", app.accessToken));
        assertEquals(Map.of("active", false), h.postForm("/oauth2/introspect", gateway, Map.of("token", app.accessToken)).json());
        assertEquals(Map.of("active", false), h.postForm("/oauth2/introspect", gateway, Map.of("token", "not.a.token")).json());
    }
}
