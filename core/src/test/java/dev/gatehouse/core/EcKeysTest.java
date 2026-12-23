package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class EcKeysTest {
    @Test
    void publicKeySurvivesARoundTripThroughJwk() {
        ECPublicKey original = (ECPublicKey) EcKeys.generate().getPublic();
        ECPublicKey restored = EcKeys.fromJwk(EcKeys.toJwk(original));
        assertEquals(original.getW(), restored.getW());
    }

    @Test
    void coordinatesAreAlwaysThirtyTwoBytes() {
        for (int i = 0; i < 200; i++) {
            Map<String, Object> jwk = EcKeys.toJwk((ECPublicKey) EcKeys.generate().getPublic());
            assertEquals(32, B64.decode((String) jwk.get("x")).length);
            assertEquals(32, B64.decode((String) jwk.get("y")).length);
        }
    }

    /** The key and thumbprint printed in the examples of RFC 9449. */
    @Test
    void thumbprintMatchesThePublishedExample() {
        Map<String, Object> jwk = Map.of("kty", "EC", "crv", "P-256",
                "x", "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
                "y", "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA");
        EcKeys.fromJwk(jwk);
        assertEquals("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", EcKeys.thumbprint(jwk));
    }

    @Test
    void thumbprintIgnoresExtraMembersAndMemberOrder() {
        Map<String, Object> jwk = EcKeys.toJwk((ECPublicKey) EcKeys.generate().getPublic());
        Map<String, Object> noisy = new HashMap<>(jwk);
        noisy.put("kid", "anything");
        noisy.put("use", "sig");
        assertEquals(EcKeys.thumbprint(jwk), EcKeys.thumbprint(noisy));
    }

    @Test
    void pointThatIsNotOnTheCurveIsRefused() {
        Map<String, Object> jwk = new HashMap<>(EcKeys.toJwk((ECPublicKey) EcKeys.generate().getPublic()));
        byte[] y = B64.decode((String) jwk.get("y"));
        y[31] ^= 1;
        jwk.put("y", B64.encode(y));
        assertEquals("malformed_key", assertThrows(TokenException.class, () -> EcKeys.fromJwk(jwk)).code());
    }

    @Test
    void privateKeyMaterialIsRefused() {
        Map<String, Object> jwk = new HashMap<>(EcKeys.toJwk((ECPublicKey) EcKeys.generate().getPublic()));
        jwk.put("d", "c2VjcmV0");
        assertEquals("private_key_sent", assertThrows(TokenException.class, () -> EcKeys.fromJwk(jwk)).code());
    }

    @Test
    void otherKeyTypesAndCurvesAreRefused() {
        assertThrows(TokenException.class, () -> EcKeys.fromJwk(Map.of("kty", "RSA", "n", "AQAB", "e", "AQAB")));
        assertThrows(TokenException.class, () -> EcKeys.fromJwk(Map.of("kty", "EC", "crv", "P-384", "x", "AA", "y", "AA")));
        assertThrows(TokenException.class, () -> EcKeys.fromJwk(Map.of("kty", "oct", "k", "AAAA")));
    }

    @Test
    void shortOrMissingCoordinatesAreRefused() {
        assertThrows(TokenException.class, () -> EcKeys.fromJwk(Map.of("kty", "EC", "crv", "P-256", "x", "AAAA", "y", "AAAA")));
        assertThrows(TokenException.class, () -> EcKeys.fromJwk(Map.of("kty", "EC", "crv", "P-256", "x", "AAAA")));
        assertThrows(TokenException.class, () -> EcKeys.fromJwk(Map.of("kty", "EC", "crv", "P-256", "x", 1, "y", 2)));
    }

    @Test
    void privateKeySurvivesStorage() {
        KeyPair pair = EcKeys.generate();
        String token = Jws.sign(Map.of("alg", "ES256"), Map.of("a", 1), EcKeys.privateKey(pair.getPrivate().getEncoded()));
        assertEquals(true, Jws.verify(Jws.parse(token), pair.getPublic()));
    }
}
