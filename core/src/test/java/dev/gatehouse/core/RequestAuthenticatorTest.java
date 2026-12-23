package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RequestAuthenticatorTest {
    private static final String URL = "https://api.example/api/notes";

    private final TestClock clock = new TestClock(1_700_000_000);
    private final KeyPair server = EcKeys.generate();
    private final KeyPair client = EcKeys.generate();
    private final KeyPair thief = EcKeys.generate();
    private final RequestAuthenticator authenticator = new RequestAuthenticator(
            new TokenVerifier(kid -> server.getPublic(), "iss", "api", clock, Duration.ofSeconds(30)),
            new DpopVerifier(new ReplayCache(clock, 1000), clock, Duration.ofSeconds(60)));
    private int counter;

    private String token(KeyPair boundTo) {
        Map<String, Object> claims = new HashMap<>(Map.of("iss", "iss", "aud", "api", "sub", "user-1", "jti", "t" + counter++,
                "scope", "notes:read", "exp", clock.seconds() + 300));
        if (boundTo != null) {
            claims.put("cnf", Map.of("jkt", EcKeys.thumbprint(EcKeys.toJwk((ECPublicKey) boundTo.getPublic()))));
        }
        return Jws.sign(Map.of("alg", "ES256", "typ", "at+jwt", "kid", "k"), claims, server.getPrivate());
    }

    private String proof(KeyPair signer, String method, String url, String accessToken) {
        Map<String, Object> header = Map.of("typ", "dpop+jwt", "alg", "ES256", "jwk", EcKeys.toJwk((ECPublicKey) signer.getPublic()));
        Map<String, Object> claims = Map.of("jti", "p" + counter++, "htm", method, "htu", url, "iat", clock.seconds(), "ath", B64.sha256(accessToken));
        return Jws.sign(header, claims, signer.getPrivate());
    }

    private String code(String authorization, List<String> proofs) {
        return assertThrows(TokenException.class, () -> authenticator.authenticate(authorization, proofs, "GET", URL)).code();
    }

    @Test
    void plainBearerTokenIsAccepted() {
        assertEquals("user-1", authenticator.authenticate("Bearer " + token(null), List.of(), "GET", URL).subject());
        assertEquals("user-1", authenticator.authenticate("bearer " + token(null), null, "GET", URL).subject());
    }

    @Test
    void boundTokenWithItsProofIsAccepted() {
        String token = token(client);
        assertEquals("user-1", authenticator.authenticate("DPoP " + token, List.of(proof(client, "GET", URL, token)), "GET", URL).subject());
    }

    @Test
    void missingOrUnknownSchemeIsRefused() {
        assertEquals("no_token", code(null, List.of()));
        assertEquals("no_token", code("", List.of()));
        assertEquals("bad_scheme", code("Basic dXNlcjpwYXNz", List.of()));
        assertEquals("bad_scheme", code(token(null), List.of()));
    }

    /** A stolen bound token sent as a plain bearer token must not work. */
    @Test
    void boundTokenCannotBeDowngradedToBearer() {
        assertEquals("dpop_missing", code("Bearer " + token(client), List.of()));
    }

    @Test
    void boundTokenWithoutAProofIsRefused() {
        assertEquals("dpop_missing", code("DPoP " + token(client), List.of()));
        assertEquals("dpop_missing", code("DPoP " + token(client), null));
    }

    /** A thief can make a perfectly valid proof with their own key. It is the wrong key. */
    @Test
    void stolenTokenWithTheThiefsOwnProofIsRefused() {
        String token = token(client);
        assertEquals("dpop_wrong_key", code("DPoP " + token, List.of(proof(thief, "GET", URL, token))));
    }

    @Test
    void aCapturedProofCannotBeReplayed() {
        String token = token(client);
        String proof = proof(client, "GET", URL, token);
        authenticator.authenticate("DPoP " + token, List.of(proof), "GET", URL);
        assertEquals("dpop_replayed", code("DPoP " + token, List.of(proof)));
    }

    @Test
    void twoProofsAreRefused() {
        String token = token(client);
        assertEquals("dpop_invalid", code("DPoP " + token, List.of(proof(client, "GET", URL, token), proof(client, "GET", URL, token))));
    }

    @Test
    void unboundTokenCannotClaimToBeBound() {
        String token = token(null);
        assertEquals("dpop_invalid", code("DPoP " + token, List.of(proof(client, "GET", URL, token))));
    }

    @Test
    void aBadTokenFailsBeforeTheProofIsLookedAt() {
        String forged = Jws.sign(Map.of("alg", "ES256", "typ", "at+jwt", "kid", "k"),
                Map.of("iss", "iss", "aud", "api", "sub", "admin", "jti", "x", "exp", clock.seconds() + 300), thief.getPrivate());
        assertEquals("bad_signature", code("Bearer " + forged, List.of()));
    }
}
