package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TokenVerifierTest {
    private static final String ISSUER = "https://auth.example";
    private static final String AUDIENCE = "gatehouse-api";

    private final TestClock clock = new TestClock(1_700_000_000);
    private final KeyPair keys = EcKeys.generate();
    private final TokenVerifier verifier = new TokenVerifier(
            kid -> "k1".equals(kid) ? keys.getPublic() : null, ISSUER, AUDIENCE, clock, Duration.ofSeconds(30));

    private Map<String, Object> header() {
        Map<String, Object> header = new HashMap<>();
        header.put("alg", "ES256");
        header.put("typ", "at+jwt");
        header.put("kid", "k1");
        return header;
    }

    private Map<String, Object> claims() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("iss", ISSUER);
        claims.put("aud", AUDIENCE);
        claims.put("sub", "user-1");
        claims.put("jti", "token-1");
        claims.put("client_id", "lab-spa");
        claims.put("scope", "notes:read notes:write");
        claims.put("roles", List.of("user"));
        claims.put("iat", clock.seconds());
        claims.put("exp", clock.seconds() + 300);
        return claims;
    }

    private String sign(Map<String, Object> header, Map<String, Object> claims) {
        return Jws.sign(header, claims, keys.getPrivate());
    }

    private String code(String token) {
        return assertThrows(TokenException.class, () -> verifier.verify(token)).code();
    }

    @Test
    void validTokenIsAcceptedAndRead() {
        AccessToken token = verifier.verify(sign(header(), claims()));
        assertEquals("user-1", token.subject());
        assertEquals("lab-spa", token.clientId());
        assertTrue(token.hasScopes(List.of("notes:read", "notes:write")));
        assertFalse(token.hasScopes(List.of("admin")));
        assertTrue(token.hasRoles(List.of("user")));
        assertFalse(token.senderConstrained());
        assertNull(token.keyThumbprint());
    }

    @Test
    void keyBindingIsRead() {
        Map<String, Object> claims = claims();
        claims.put("cnf", Map.of("jkt", "thumb"));
        AccessToken token = verifier.verify(sign(header(), claims));
        assertTrue(token.senderConstrained());
        assertEquals("thumb", token.keyThumbprint());
    }

    @Test
    void unreadableKeyBindingIsRefusedInsteadOfIgnored() {
        Map<String, Object> claims = claims();
        claims.put("cnf", Map.of("jkt", 5));
        assertEquals("malformed", code(sign(header(), claims)));
    }

    @Test
    void expiredTokenIsRefused() {
        String token = sign(header(), claims());
        clock.advanceSeconds(331);
        assertEquals("expired", code(token));
    }

    @Test
    void smallClockDifferenceIsTolerated() {
        String token = sign(header(), claims());
        clock.advanceSeconds(320);
        assertEquals("user-1", verifier.verify(token).subject());
    }

    @Test
    void tokenFromTheFutureIsRefused() {
        Map<String, Object> claims = claims();
        claims.put("iat", clock.seconds() + 600);
        claims.put("exp", clock.seconds() + 900);
        assertEquals("not_yet_valid", code(sign(header(), claims)));
    }

    @Test
    void notBeforeIsEnforced() {
        Map<String, Object> claims = claims();
        claims.put("nbf", clock.seconds() + 120);
        assertEquals("not_yet_valid", code(sign(header(), claims)));
    }

    @Test
    void wrongIssuerIsRefused() {
        Map<String, Object> claims = claims();
        claims.put("iss", "https://evil.example");
        assertEquals("wrong_issuer", code(sign(header(), claims)));
    }

    @Test
    void tokenForAnotherApiIsRefused() {
        Map<String, Object> claims = claims();
        claims.put("aud", "some-other-api");
        assertEquals("wrong_audience", code(sign(header(), claims)));
    }

    @Test
    void audienceMayBeAList() {
        Map<String, Object> claims = claims();
        claims.put("aud", List.of("other", AUDIENCE));
        assertEquals("user-1", verifier.verify(sign(header(), claims)).subject());
        claims.put("aud", List.of("other"));
        assertEquals("wrong_audience", code(sign(header(), claims)));
    }

    /** An ID token is signed by the same key. It still must not work as an access token. */
    @Test
    void idTokenCannotBeUsedAsAnAccessToken() {
        Map<String, Object> header = header();
        header.put("typ", "JWT");
        assertEquals("wrong_type", code(sign(header, claims())));
    }

    @Test
    void unknownKeyIdIsRefused() {
        Map<String, Object> header = header();
        header.put("kid", "k2");
        assertEquals("unknown_key", code(sign(header, claims())));
        header.remove("kid");
        assertEquals("unknown_key", code(sign(header, claims())));
    }

    @Test
    void tokenSignedByAnotherKeyIsRefused() {
        String forged = Jws.sign(header(), claims(), EcKeys.generate().getPrivate());
        assertEquals("bad_signature", code(forged));
    }

    @Test
    void unsignedTokenIsRefused() {
        String header = B64.encode("{\"alg\":\"none\",\"typ\":\"at+jwt\",\"kid\":\"k1\"}".getBytes(StandardCharsets.UTF_8));
        String body = B64.encode(Json.write(claims()));
        assertEquals("bad_algorithm", code(header + "." + body + "."));
    }

    @Test
    void addingAScopeAfterSigningIsDetected() {
        String[] parts = sign(header(), claims()).split("\\.");
        Map<String, Object> more = claims();
        more.put("scope", "notes:read notes:write admin");
        assertEquals("bad_signature", code(parts[0] + "." + B64.encode(Json.write(more)) + "." + parts[2]));
    }

    @Test
    void missingSubjectOrIdentifierIsRefused() {
        Map<String, Object> claims = claims();
        claims.remove("sub");
        assertEquals("malformed", code(sign(header(), claims)));
        claims = claims();
        claims.remove("jti");
        assertEquals("malformed", code(sign(header(), claims)));
    }

    @Test
    void missingOrTextExpiryIsRefused() {
        Map<String, Object> claims = claims();
        claims.remove("exp");
        assertEquals("malformed", code(sign(header(), claims)));
        claims.put("exp", "tomorrow");
        assertEquals("malformed", code(sign(header(), claims)));
    }

    @Test
    void scopeStringIsSplitOnSpaces() {
        assertEquals(List.of("a", "b", "c"), List.copyOf(AccessToken.parseScopes(" a  b c ")));
        assertTrue(AccessToken.parseScopes(null).isEmpty());
        assertTrue(AccessToken.parseScopes("  ").isEmpty());
    }
}
