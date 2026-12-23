package dev.gatehouse.stack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.gatehouse.core.B64;
import dev.gatehouse.core.EcKeys;
import dev.gatehouse.core.Jws;
import dev.gatehouse.stack.Harness.App;
import dev.gatehouse.stack.Harness.Browser;
import dev.gatehouse.stack.Harness.Reply;
import java.security.interfaces.ECPublicKey;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The pages a person goes through, and everything that can go wrong on the way. */
class SignInFlowTest {
    private final Harness h = Harness.get();

    @Test
    void aPersonSignsInAllowsAccessAndTheAppGetsTokens() {
        App app = h.new App();
        Browser browser = h.new Browser();

        Reply back = browser.authorize(app, "asha", "openid profile notes:read");
        assertEquals(302, back.status());
        assertTrue(back.header("location").startsWith(h.redirectUri + "?"));
        assertEquals(browser.state, back.redirect().get("state"));
        assertEquals(h.base, back.redirect().get("iss"));

        Reply tokens = app.redeem(back.redirect().get("code"), browser.verifier);
        assertEquals(200, tokens.status());
        assertEquals("no-store", tokens.header("cache-control"));
        assertEquals("DPoP", tokens.json().get("token_type"));
        assertEquals("openid profile notes:read", tokens.json().get("scope"));
        assertNotNull(app.refreshToken);

        Map<String, Object> claims = app.claims();
        assertEquals(h.base, claims.get("iss"));
        assertEquals("gatehouse-api", claims.get("aud"));
        assertEquals("lab-spa", claims.get("client_id"));
        assertEquals(List.of("user"), claims.get("roles"));
        String thumbprint = EcKeys.thumbprint(EcKeys.toJwk((ECPublicKey) app.keys.getPublic()));
        assertEquals(Map.of("jkt", thumbprint), claims.get("cnf"));
        assertEquals("at+jwt", Jws.parse(app.accessToken).header().get("typ"));
    }

    @Test
    void theIdTokenNamesThePersonAndEchoesTheNonce() {
        App app = h.new App();
        Browser browser = h.new Browser();
        app.redeem(browser.authorize(app, "asha", "openid profile").redirect().get("code"), browser.verifier);

        Jws.Parsed idToken = Jws.parse(app.idToken);
        assertEquals("JWT", idToken.header().get("typ"));
        assertEquals("lab-spa", idToken.claims().get("aud"));
        assertEquals(browser.nonce, idToken.claims().get("nonce"));
        assertEquals("Asha Rao", idToken.claims().get("name"));
        assertEquals(app.claims().get("sub"), idToken.claims().get("sub"));
    }

    @Test
    void noIdTokenWithoutTheOpenidScope() {
        App app = h.new App().signIn("asha", "notes:read");
        assertNull(app.idToken);
    }

    @Test
    void userinfoAnswersOnlyWithAProofAndTheRightScope() {
        App app = h.new App().signIn("asha", "openid profile");
        String url = h.base + "/oauth2/userinfo";
        Reply ok = h.send("GET", url, Map.of("Authorization", "DPoP " + app.accessToken, "DPoP", app.proof("GET", url, app.accessToken)), null);
        assertEquals(200, ok.status());
        assertEquals("asha", ok.json().get("preferred_username"));

        Reply noProof = h.send("GET", url, Map.of("Authorization", "DPoP " + app.accessToken), null);
        assertEquals(401, noProof.status());
        assertEquals("dpop_missing", noProof.json().get("reason"));

        App other = h.new App().signIn("asha", "notes:read");
        Reply noScope = h.send("GET", url, Map.of("Authorization", "DPoP " + other.accessToken, "DPoP", other.proof("GET", url, other.accessToken)), null);
        assertEquals(403, noScope.status());
    }

    @Test
    void consentIsAskedOnceThenRemembered() {
        Browser first = h.new Browser();
        Reply page = first.open("/oauth2/authorize?" + Harness.encode(first.request("openid notes:write")));
        page = first.open(first.login(page, "ravi", Harness.PASSWORD).header("location"));
        assertTrue(page.body().contains("Allow access?"));
        assertTrue(page.body().contains("Create and delete your notes"));
        assertEquals(302, first.decide(page, "approve").status());

        Reply again = first.open("/oauth2/authorize?" + Harness.encode(first.request("openid notes:write")));
        assertEquals(302, again.status(), "an already signed-in person who already allowed these scopes goes straight back");
        assertNotNull(again.redirect().get("code"));

        Reply forced = first.open("/oauth2/authorize?" + Harness.encode(first.request("openid notes:write")) + "&prompt=consent");
        assertTrue(forced.body().contains("Allow access?"));
    }

    @Test
    void denyingSendsAnErrorBackAndNoCode() {
        Browser browser = h.new Browser();
        Reply page = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid profile")) + "&prompt=consent");
        page = browser.open(browser.login(page, "asha", Harness.PASSWORD).header("location"));
        Reply back = browser.decide(page, "deny");
        assertEquals(302, back.status());
        assertEquals("access_denied", back.redirect().get("error"));
        assertEquals(browser.state, back.redirect().get("state"));
        assertNull(back.redirect().get("code"));
    }

    @Test
    void aWrongPasswordAndAnUnknownUserGetTheSameAnswer() {
        Browser browser = h.new Browser();
        Reply page = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")));
        Reply wrong = browser.login(page, "asha", "not-the-password");
        Reply unknown = browser.login(page, "nobody-" + B64.random(4), "not-the-password");
        assertEquals(401, wrong.status());
        assertEquals(401, unknown.status());
        assertTrue(wrong.body().contains("That username and password do not match."));
        assertTrue(unknown.body().contains("That username and password do not match."));
        assertFalse(browser.cookies.containsKey("GH_SESSION"));
    }

    @Test
    void fiveWrongPasswordsLockTheUsernameForAWhile() {
        Browser browser = h.new Browser();
        String target = "target-" + B64.random(4).toLowerCase();
        Reply page = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")));
        for (int i = 0; i < 5; i++) {
            assertEquals(401, browser.login(page, target, "guess-" + i).status());
        }
        Reply locked = browser.login(page, target, "guess-6");
        assertEquals(429, locked.status());
        assertTrue(locked.body().contains("Too many failed attempts"));
    }

    @Test
    void theLoginFormCannotBeSubmittedFromAnotherSite() {
        Browser browser = h.new Browser();
        Reply page = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")));
        Map<String, String> form = Harness.hiddenFields(page.body(), "/oauth2/login");
        form.put("username", "asha");
        form.put("password", Harness.PASSWORD);

        Map<String, String> forged = new HashMap<>(form);
        forged.put("csrf", B64.random(32));
        assertEquals(400, browser.submit("/oauth2/login", forged).status());

        browser.cookies.remove("GH_CSRF");
        assertEquals(400, browser.submit("/oauth2/login", form).status());
        assertFalse(browser.cookies.containsKey("GH_SESSION"));
    }

    @Test
    void sessionAndFormCookiesAreHiddenFromScripts() {
        Browser browser = h.new Browser();
        Reply page = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")));
        String csrf = page.headers().get("set-cookie").get(0);
        assertTrue(csrf.contains("HttpOnly") && csrf.contains("SameSite=Strict"));
        String session = browser.login(page, "asha", Harness.PASSWORD).headers().get("set-cookie").get(0);
        assertTrue(session.startsWith("GH_SESSION=") && session.contains("HttpOnly") && session.contains("SameSite=Lax"));
    }

    @Test
    void signInPagesRunNoScriptsAndCannotBeFramed() {
        Browser browser = h.new Browser();
        Reply page = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")));
        assertFalse(page.body().toLowerCase().contains("<script"));
        assertTrue(page.header("content-security-policy").contains("default-src 'none'"));
        assertFalse(page.header("content-security-policy").contains("script-src"));
        assertEquals("DENY", page.header("x-frame-options"));
        assertEquals("no-store", page.header("cache-control"));
    }

    // ---- requests that must never redirect, because the destination cannot be trusted

    @Test
    void anUnknownClientIsToldOnAPageNotByRedirect() {
        Browser browser = h.new Browser();
        Map<String, String> query = browser.request("openid");
        query.put("client_id", "no-such-app");
        Reply reply = browser.open("/oauth2/authorize?" + Harness.encode(query));
        assertEquals(400, reply.status());
        assertNull(reply.header("location"));
    }

    @Test
    void anUnregisteredReturnAddressIsNeverRedirectedTo() {
        Browser browser = h.new Browser();
        for (String address : List.of("https://evil.example/steal", h.redirectUri + "/../evil", h.redirectUri + "?x=1",
                h.redirectUri.replace("localhost", "LOCALHOST"), h.redirectUri + "#frag")) {
            Map<String, String> query = browser.request("openid");
            query.put("redirect_uri", address);
            Reply reply = browser.open("/oauth2/authorize?" + Harness.encode(query));
            assertEquals(400, reply.status(), address);
            assertNull(reply.header("location"), address);
        }
    }

    @Test
    void aRepeatedParameterIsRefused() {
        Browser browser = h.new Browser();
        Reply reply = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")) + "&redirect_uri=https%3A%2F%2Fevil.example");
        assertEquals(400, reply.status());
        assertNull(reply.header("location"));
    }

    // ---- requests that are wrong but may be reported back to the app

    @Test
    void pkceIsRequired() {
        Browser browser = h.new Browser();
        Map<String, String> query = browser.request("openid");
        query.remove("code_challenge");
        Reply reply = browser.open("/oauth2/authorize?" + Harness.encode(query));
        assertEquals(302, reply.status());
        assertEquals("invalid_request", reply.redirect().get("error"));
        assertEquals(browser.state, reply.redirect().get("state"));
    }

    @Test
    void theWeakPlainPkceMethodIsRefused() {
        Browser browser = h.new Browser();
        Map<String, String> query = browser.request("openid");
        query.put("code_challenge_method", "plain");
        assertEquals("invalid_request", browser.open("/oauth2/authorize?" + Harness.encode(query)).redirect().get("error"));
    }

    @Test
    void theImplicitFlowIsNotOffered() {
        Browser browser = h.new Browser();
        Map<String, String> query = browser.request("openid");
        query.put("response_type", "token");
        assertEquals("unsupported_response_type", browser.open("/oauth2/authorize?" + Harness.encode(query)).redirect().get("error"));
    }

    @Test
    void aScopeTheAppIsNotRegisteredForIsRefused() {
        Browser browser = h.new Browser();
        assertEquals("invalid_scope", browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid stats:read"))).redirect().get("error"));
        assertEquals("invalid_scope", browser.open("/oauth2/authorize?" + Harness.encode(browser.request(""))).redirect().get("error"));
    }

    @Test
    void anOrdinaryUserCannotHandOutTheAdminScope() {
        App user = h.new App().signIn("asha", "openid notes:read admin");
        assertEquals("openid notes:read", user.lastTokenResponse.get("scope"));

        App admin = h.new App().signIn("admin", "openid notes:read admin");
        assertEquals("openid notes:read admin", admin.lastTokenResponse.get("scope"));
        assertTrue(((List<?>) admin.claims().get("roles")).contains("admin"));
    }

    @Test
    void signingOutEndsTheBrowserSessionButOnlyFromThisSite() {
        Browser browser = h.new Browser();
        browser.authorize(h.new App(), "asha", "openid");
        assertTrue(browser.cookies.containsKey("GH_SESSION"));

        Map<String, String> fromElsewhere = new HashMap<>(browser.cookieHeader());
        fromElsewhere.put("Origin", "https://evil.example");
        assertEquals(403, h.send("POST", h.base + "/oauth2/logout", fromElsewhere, null).status());

        Map<String, String> fromHere = new HashMap<>(browser.cookieHeader());
        fromHere.put("Origin", h.base);
        assertEquals(204, h.send("POST", h.base + "/oauth2/logout", fromHere, null).status());

        Reply after = browser.open("/oauth2/authorize?" + Harness.encode(browser.request("openid")));
        assertTrue(after.body().contains("action=\"/oauth2/login\""), "the old session cookie no longer works");
    }
}
