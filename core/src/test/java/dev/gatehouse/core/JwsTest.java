package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JwsTest {
    private final KeyPair keys = EcKeys.generate();

    private String token() {
        return Jws.sign(Map.of("alg", "ES256", "typ", "JWT"), Map.of("sub", "asha", "scope", "notes:read"), keys.getPrivate());
    }

    private static String part(String json) {
        return B64.encode(json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void signedTokenVerifiesWithItsPublicKey() {
        Jws.Parsed parsed = Jws.parse(token());
        assertTrue(Jws.verify(parsed, keys.getPublic()));
        assertEquals("asha", parsed.claims().get("sub"));
    }

    @Test
    void signatureIsRawRAndSNotDer() {
        assertEquals(64, Jws.parse(token()).signature().length);
    }

    @Test
    void anotherKeyDoesNotVerify() {
        assertFalse(Jws.verify(Jws.parse(token()), EcKeys.generate().getPublic()));
    }

    @Test
    void changedClaimsBreakTheSignature() {
        String[] parts = token().split("\\.");
        String forged = parts[0] + "." + part("{\"sub\":\"asha\",\"scope\":\"admin\"}") + "." + parts[2];
        assertFalse(Jws.verify(Jws.parse(forged), keys.getPublic()));
    }

    @Test
    void changedHeaderBreaksTheSignature() {
        String[] parts = token().split("\\.");
        String forged = part("{\"alg\":\"ES256\",\"typ\":\"at+jwt\"}") + "." + parts[1] + "." + parts[2];
        assertFalse(Jws.verify(Jws.parse(forged), keys.getPublic()));
    }

    @Test
    void unsignedTokenIsNeverVerified() {
        String unsigned = part("{\"alg\":\"none\"}") + "." + part("{\"sub\":\"admin\"}") + ".";
        assertFalse(Jws.verify(Jws.parse(unsigned), keys.getPublic()));
    }

    @Test
    void anotherAlgorithmNameIsRefusedEvenWithAValidSignature() {
        String[] parts = token().split("\\.");
        String relabelled = part("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + parts[1] + "." + parts[2];
        assertFalse(Jws.verify(Jws.parse(relabelled), keys.getPublic()));
    }

    @Test
    void truncatedSignatureIsRefused() {
        String t = token();
        assertFalse(Jws.verify(Jws.parse(t.substring(0, t.length() - 4)), keys.getPublic()));
    }

    @Test
    void tokenMustHaveThreeParts() {
        assertThrows(TokenException.class, () -> Jws.parse("only.two"));
        assertThrows(TokenException.class, () -> Jws.parse("a.b.c.d"));
        assertThrows(TokenException.class, () -> Jws.parse(""));
        assertThrows(TokenException.class, () -> Jws.parse(null));
    }

    @Test
    void oversizedTokenIsRefusedBeforeDecoding() {
        assertThrows(TokenException.class, () -> Jws.parse("a".repeat(9000) + ".b.c"));
    }

    @Test
    void paddedOrStandardBase64IsRefused() {
        String[] parts = token().split("\\.");
        assertThrows(TokenException.class, () -> Jws.parse(parts[0] + "=." + parts[1] + "." + parts[2]));
        assertThrows(TokenException.class, () -> Jws.parse(parts[0] + "." + parts[1] + "+/." + parts[2]));
    }

    @Test
    void duplicateClaimNamesAreRefused() {
        String twice = part("{\"alg\":\"ES256\"}") + "." + part("{\"sub\":\"asha\",\"sub\":\"admin\"}") + ".AAAA";
        assertThrows(TokenException.class, () -> Jws.parse(twice));
    }

    @Test
    void headerMustBeAJsonObject() {
        assertThrows(TokenException.class, () -> Jws.parse(part("[1,2]") + "." + part("{}") + ".AAAA"));
        assertThrows(TokenException.class, () -> Jws.parse(part("null") + "." + part("{}") + ".AAAA"));
    }
}
