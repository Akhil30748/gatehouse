package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DpopVerifierTest {
    private static final String URL = "https://api.example/api/notes";

    private final TestClock clock = new TestClock(1_700_000_000);
    private final DpopVerifier verifier = new DpopVerifier(new ReplayCache(clock, 1000), clock, Duration.ofSeconds(60));
    private final KeyPair keys = EcKeys.generate();
    private int counter;

    private Map<String, Object> header(KeyPair pair) {
        Map<String, Object> header = new HashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("alg", "ES256");
        header.put("jwk", EcKeys.toJwk((ECPublicKey) pair.getPublic()));
        return header;
    }

    private Map<String, Object> claims(String method, String url, String accessToken) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("jti", "proof-" + counter++);
        claims.put("htm", method);
        claims.put("htu", url);
        claims.put("iat", clock.seconds());
        if (accessToken != null) {
            claims.put("ath", B64.sha256(accessToken));
        }
        return claims;
    }

    private String proof(String method, String url, String accessToken) {
        return Jws.sign(header(keys), claims(method, url, accessToken), keys.getPrivate());
    }

    private String code(String proof, String method, String url, String accessToken) {
        return assertThrows(TokenException.class, () -> verifier.verify(proof, method, url, accessToken)).code();
    }

    @Test
    void validProofReturnsTheKeyThumbprint() {
        String expected = EcKeys.thumbprint(EcKeys.toJwk((ECPublicKey) keys.getPublic()));
        assertEquals(expected, verifier.verify(proof("GET", URL, "token"), "GET", URL, "token"));
    }

    @Test
    void proofWithoutATokenWorksAtTheTokenEndpoint() {
        String url = "https://auth.example/oauth2/token";
        assertEquals(43, verifier.verify(proof("POST", url, null), "POST", url, null).length());
    }

    @Test
    void missingProofIsRefused() {
        assertEquals("dpop_missing", code(null, "GET", URL, "token"));
        assertEquals("dpop_missing", code(" ", "GET", URL, "token"));
    }

    @Test
    void theSameProofCannotBeUsedTwice() {
        String proof = proof("GET", URL, "token");
        verifier.verify(proof, "GET", URL, "token");
        assertEquals("dpop_replayed", code(proof, "GET", URL, "token"));
    }

    @Test
    void aReplayIsStillRefusedAtTheEdgeOfTheTimeWindow() {
        String proof = proof("GET", URL, "token");
        verifier.verify(proof, "GET", URL, "token");
        clock.advanceSeconds(60);
        assertEquals("dpop_replayed", code(proof, "GET", URL, "token"));
        clock.advanceSeconds(1);
        assertEquals("dpop_stale", code(proof, "GET", URL, "token"));
    }

    @Test
    void proofForAnotherMethodIsRefused() {
        assertEquals("dpop_wrong_request", code(proof("GET", URL, "token"), "DELETE", URL, "token"));
    }

    @Test
    void proofForAnotherUrlIsRefused() {
        assertEquals("dpop_wrong_request", code(proof("GET", URL, "token"), "GET", "https://api.example/api/admin", "token"));
        assertEquals("dpop_wrong_request", code(proof("GET", URL, "token"), "GET", "https://evil.example/api/notes", "token"));
        assertEquals("dpop_wrong_request", code(proof("GET", "/api/notes", "token"), "GET", URL, "token"));
    }

    @Test
    void queryFragmentCaseAndDefaultPortDoNotMatter() {
        verifier.verify(proof("GET", URL + "?page=2#top", "t"), "GET", URL, "t");
        verifier.verify(proof("GET", "HTTPS://API.example:443/api/notes", "t"), "GET", URL, "t");
        assertEquals("https://api.example/", DpopVerifier.normalize("https://api.example"));
        assertEquals("http://localhost:9000/a", DpopVerifier.normalize("http://localhost:9000/a?x=1"));
    }

    @Test
    void pathCaseDoesMatter() {
        assertEquals("dpop_wrong_request", code(proof("GET", "https://api.example/API/notes", "t"), "GET", URL, "t"));
    }

    @Test
    void oldProofIsRefused() {
        String proof = proof("GET", URL, "token");
        clock.advanceSeconds(61);
        assertEquals("dpop_stale", code(proof, "GET", URL, "token"));
    }

    @Test
    void proofFromTheFutureIsRefused() {
        Map<String, Object> claims = claims("GET", URL, "token");
        claims.put("iat", clock.seconds() + 600);
        assertEquals("dpop_stale", code(Jws.sign(header(keys), claims, keys.getPrivate()), "GET", URL, "token"));
    }

    /** This is the stolen-token case: the thief has the token but can only sign with their own key. */
    @Test
    void proofForADifferentAccessTokenIsRefused() {
        assertEquals("dpop_wrong_token", code(proof("GET", URL, "other-token"), "GET", URL, "token"));
        assertEquals("dpop_wrong_token", code(proof("GET", URL, null), "GET", URL, "token"));
    }

    @Test
    void proofSignedByAKeyOtherThanTheOneItCarriesIsRefused() {
        KeyPair other = EcKeys.generate();
        String forged = Jws.sign(header(keys), claims("GET", URL, "token"), other.getPrivate());
        assertEquals("dpop_invalid", code(forged, "GET", URL, "token"));
    }

    @Test
    void anOrdinaryTokenIsNotAProof() {
        Map<String, Object> header = header(keys);
        header.put("typ", "JWT");
        assertEquals("dpop_invalid", code(Jws.sign(header, claims("GET", URL, "token"), keys.getPrivate()), "GET", URL, "token"));
    }

    @Test
    void proofWithoutAKeyOrWithAPrivateKeyIsRefused() {
        Map<String, Object> header = header(keys);
        header.remove("jwk");
        assertEquals("dpop_invalid", code(Jws.sign(header, claims("GET", URL, "token"), keys.getPrivate()), "GET", URL, "token"));

        Map<String, Object> leaking = header(keys);
        Map<String, Object> jwk = new HashMap<>(EcKeys.toJwk((ECPublicKey) keys.getPublic()));
        jwk.put("d", "AAAA");
        leaking.put("jwk", jwk);
        assertEquals("private_key_sent", code(Jws.sign(leaking, claims("GET", URL, "token"), keys.getPrivate()), "GET", URL, "token"));
    }

    @Test
    void proofWithoutIdentifierOrTimeIsRefused() {
        Map<String, Object> claims = claims("GET", URL, "token");
        claims.remove("jti");
        assertEquals("dpop_invalid", code(Jws.sign(header(keys), claims, keys.getPrivate()), "GET", URL, "token"));
        claims = claims("GET", URL, "token");
        claims.remove("iat");
        assertEquals("dpop_invalid", code(Jws.sign(header(keys), claims, keys.getPrivate()), "GET", URL, "token"));
        claims = claims("GET", URL, "token");
        claims.put("jti", "x".repeat(200));
        assertEquals("dpop_invalid", code(Jws.sign(header(keys), claims, keys.getPrivate()), "GET", URL, "token"));
    }

    @Test
    void twoClientsMayUseTheSameProofIdentifier() {
        KeyPair other = EcKeys.generate();
        Map<String, Object> claims = claims("GET", URL, "token");
        verifier.verify(Jws.sign(header(keys), claims, keys.getPrivate()), "GET", URL, "token");
        verifier.verify(Jws.sign(header(other), claims, other.getPrivate()), "GET", URL, "token");
    }
}
