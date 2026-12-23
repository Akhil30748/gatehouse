package dev.gatehouse.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.gatehouse.core.B64;
import dev.gatehouse.core.EcKeys;
import dev.gatehouse.core.Json;
import dev.gatehouse.core.Jws;
import dev.gatehouse.core.Pkce;
import jakarta.servlet.http.Cookie;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Everything that depends on time passing, run against the real server with a clock the test
 * moves by hand, and a look at what actually ends up in the database.
 */
@SpringBootTest(properties = {
        "spring.config.name=auth",
        "spring.datasource.url=jdbc:h2:mem:auth-time;DB_CLOSE_DELAY=-1",
        "gatehouse.auth.issuer=http://auth.test",
        "gatehouse.auth.demo=true",
        "gatehouse.auth.demo-password=clock-test-password",
        "gatehouse.auth.password-iterations=1000"})
@AutoConfigureMockMvc
class TimeAndStorageTest {
    static final class ManualClock extends Clock {
        volatile long millis = System.currentTimeMillis();

        void advanceSeconds(long seconds) {
            millis += seconds * 1000;
        }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(millis); }
        @Override public long millis() { return millis; }
    }

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        ManualClock manualClock() {
            return new ManualClock();
        }
    }

    private static final String ISSUER = "http://auth.test";
    private static final String REDIRECT = ISSUER + "/lab.html";

    @Autowired MockMvc mvc;
    @Autowired ManualClock clock;
    @Autowired JdbcClient db;
    @Autowired KeyService keys;
    @Autowired LoginThrottle throttle;

    private final KeyPair appKeys = EcKeys.generate();
    private final String verifier = B64.random(48);
    private Cookie session;

    private String proof(String method, String path, String accessToken) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("alg", "ES256");
        header.put("jwk", EcKeys.toJwk((ECPublicKey) appKeys.getPublic()));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("htm", method);
        claims.put("htu", ISSUER + path);
        claims.put("iat", clock.millis() / 1000);
        if (accessToken != null) {
            claims.put("ath", B64.sha256(accessToken));
        }
        return Jws.sign(header, claims, appKeys.getPrivate());
    }

    private MockHttpServletRequestBuilder withRequest(MockHttpServletRequestBuilder builder) {
        return builder.param("response_type", "code").param("client_id", "lab-spa").param("redirect_uri", REDIRECT)
                .param("scope", "openid profile notes:read").param("state", "s").param("code_challenge", Pkce.challenge(verifier))
                .param("code_challenge_method", "S256");
    }

    /** Signs in as a sample user through the real pages and returns the authorization code. */
    private String signInForCode() throws Exception {
        MockHttpServletResponse page = mvc.perform(withRequest(get("/oauth2/authorize"))).andReturn().getResponse();
        Cookie csrf = page.getCookie("GH_CSRF");
        MockHttpServletResponse login = mvc.perform(withRequest(post("/oauth2/login")).cookie(csrf)
                .param("csrf", csrf.getValue()).param("username", "asha").param("password", "clock-test-password")).andReturn().getResponse();
        assertEquals(303, login.getStatus());
        session = login.getCookie("GH_SESSION");
        MockHttpServletResponse consent = mvc.perform(withRequest(post("/oauth2/consent")).cookie(csrf, session)
                .param("csrf", csrf.getValue()).param("decision", "approve")).andReturn().getResponse();
        assertEquals(302, consent.getStatus());
        return codeFrom(consent);
    }

    private static String codeFrom(MockHttpServletResponse response) {
        String location = response.getHeader("Location");
        for (String pair : location.substring(location.indexOf('?') + 1).split("&")) {
            if (pair.startsWith("code=")) {
                return URLDecoder.decode(pair.substring(5), StandardCharsets.UTF_8);
            }
        }
        throw new AssertionError("no code in " + location);
    }

    private MockHttpServletResponse redeem(String code) throws Exception {
        return mvc.perform(post("/oauth2/token").contentType("application/x-www-form-urlencoded").header("DPoP", proof("POST", "/oauth2/token", null))
                .param("grant_type", "authorization_code").param("client_id", "lab-spa").param("code", code)
                .param("redirect_uri", REDIRECT).param("code_verifier", verifier)).andReturn().getResponse();
    }

    private MockHttpServletResponse refresh(String refreshToken) throws Exception {
        return mvc.perform(post("/oauth2/token").contentType("application/x-www-form-urlencoded").header("DPoP", proof("POST", "/oauth2/token", null))
                .param("grant_type", "refresh_token").param("client_id", "lab-spa").param("refresh_token", refreshToken)).andReturn().getResponse();
    }

    private int userinfo(String accessToken) throws Exception {
        return mvc.perform(get("/oauth2/userinfo").header("Authorization", "DPoP " + accessToken)
                .header("DPoP", proof("GET", "/oauth2/userinfo", accessToken))).andReturn().getResponse().getStatus();
    }

    private static Map<String, Object> json(MockHttpServletResponse response) throws Exception {
        return Json.parseObject(response.getContentAsByteArray());
    }

    @Test
    void anAuthorizationCodeLastsOneMinute() throws Exception {
        String code = signInForCode();
        clock.advanceSeconds(61);
        MockHttpServletResponse late = redeem(code);
        assertEquals(400, late.getStatus());
        assertEquals("invalid_grant", json(late).get("error"));
    }

    @Test
    void anAccessTokenStopsWorkingWhenItExpires() throws Exception {
        String access = (String) json(redeem(signInForCode())).get("access_token");
        assertEquals(200, userinfo(access));
        clock.advanceSeconds(299);
        assertEquals(200, userinfo(access));
        clock.advanceSeconds(40);
        assertEquals(401, userinfo(access));
    }

    @Test
    void aRefreshTokenStopsWorkingAfterItsLifetime() throws Exception {
        String refreshToken = (String) json(redeem(signInForCode())).get("refresh_token");
        clock.advanceSeconds(14L * 24 * 3600 + 1);
        MockHttpServletResponse late = refresh(refreshToken);
        assertEquals(400, late.getStatus());
        assertTrue(json(late).get("error_description").toString().contains("expired"));
    }

    @Test
    void aBrowserSessionEndsAfterAnHour() throws Exception {
        signInForCode();
        MockHttpServletResponse still = mvc.perform(withRequest(get("/oauth2/authorize")).cookie(session)).andReturn().getResponse();
        assertEquals(302, still.getStatus(), "signed in and already allowed: straight back with a new code");
        clock.advanceSeconds(3601);
        MockHttpServletResponse after = mvc.perform(withRequest(get("/oauth2/authorize")).cookie(session)).andReturn().getResponse();
        assertEquals(200, after.getStatus());
        assertTrue(after.getContentAsString().contains("action=\"/oauth2/login\""));
    }

    @Test
    void aDpopProofCannotBeReusedAtTheTokenEndpoint() throws Exception {
        String code = signInForCode();
        String proof = proof("POST", "/oauth2/token", null);
        MockHttpServletRequestBuilder request = post("/oauth2/token").contentType("application/x-www-form-urlencoded").header("DPoP", proof)
                .param("grant_type", "authorization_code").param("client_id", "lab-spa").param("code", "wrong-code")
                .param("redirect_uri", REDIRECT).param("code_verifier", verifier);
        assertEquals("invalid_grant", json(mvc.perform(request).andReturn().getResponse()).get("error"));
        assertEquals("invalid_dpop_proof", json(mvc.perform(request).andReturn().getResponse()).get("error"));
        assertEquals(200, redeem(code).getStatus());
    }

    @Test
    void aRetiredKeyStaysPublishedUntilItsLastTokenHasExpired() throws Exception {
        String access = (String) json(redeem(signInForCode())).get("access_token");
        String oldKey = (String) Jws.parse(access).header().get("kid");
        String standby = keys.published().stream().map(key -> (String) key.get("kid")).filter(kid -> !kid.equals(oldKey)).findFirst().orElseThrow();

        String newKey = keys.rotate();
        assertEquals(standby, newKey, "the key that was published as standby is the one that takes over");
        assertNotEquals(oldKey, newKey);
        assertEquals(3, keys.published().size(), "retired, signing and the new standby");
        assertEquals(200, userinfo(access), "a token signed by the retired key still verifies");

        clock.advanceSeconds(300 + 3600 + 1);
        keys.rotate();
        assertFalse(keys.published().stream().anyMatch(key -> key.get("kid").equals(oldKey)), "long after its tokens expired, the old key is gone");
    }

    @Test
    void aLockedUsernameUnlocksAfterAMinute() {
        String name = "locked-" + B64.random(4);
        for (int i = 0; i < 5; i++) {
            assertFalse(throttle.locked(name));
            throttle.failed(name);
        }
        assertTrue(throttle.locked(name));
        clock.advanceSeconds(59);
        assertTrue(throttle.locked(name));
        clock.advanceSeconds(2);
        assertFalse(throttle.locked(name));
    }

    @Test
    void oldFailuresDoNotAddUpToALockForever() {
        String name = "slow-" + B64.random(4);
        for (int i = 0; i < 12; i++) {
            throttle.failed(name);
            assertFalse(throttle.locked(name), "one failure every two minutes never locks");
            clock.advanceSeconds(120);
        }
    }

    @Test
    void aSuccessfulSignInClearsEarlierFailures() {
        String name = "typo-" + B64.random(4);
        for (int i = 0; i < 4; i++) {
            throttle.failed(name);
        }
        throttle.succeeded(name);
        for (int i = 0; i < 4; i++) {
            throttle.failed(name);
        }
        assertFalse(throttle.locked(name));
    }

    /** If the database leaked, nothing in it could be used as a credential. */
    @Test
    void theDatabaseHoldsNoUsableSecrets() throws Exception {
        String code = signInForCode();
        Map<String, Object> tokens = json(redeem(code));
        String refreshToken = (String) tokens.get("refresh_token");

        List<String> stored = db.sql("SELECT code_hash FROM auth_codes UNION ALL SELECT token_hash FROM refresh_tokens "
                + "UNION ALL SELECT id_hash FROM sessions UNION ALL SELECT password_hash FROM users "
                + "UNION ALL SELECT COALESCE(secret_hash, '') FROM clients").query(String.class).list();
        assertFalse(stored.contains(code));
        assertFalse(stored.contains(refreshToken));
        assertFalse(stored.contains(session.getValue()));
        assertFalse(stored.contains("clock-test-password"));
        assertTrue(stored.contains(B64.sha256(code)));
        assertTrue(stored.contains(B64.sha256(refreshToken)));
        assertTrue(stored.stream().filter(value -> value.startsWith("pbkdf2-sha256$")).count() >= 3);

        String audit = db.sql("SELECT detail FROM audit").query(String.class).list().toString();
        assertFalse(audit.contains(code) || audit.contains(refreshToken) || audit.contains((String) tokens.get("access_token")));
    }
}
