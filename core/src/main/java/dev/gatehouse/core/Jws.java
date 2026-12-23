package dev.gatehouse.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Map;

/**
 * Signed tokens in JWS compact form (RFC 7515) with ES256 only.
 *
 * <p>Parsing and verifying are separate steps so a caller can read the header to choose a key,
 * but nothing in a parsed token may be trusted until {@link #verify} has returned true.
 */
public final class Jws {
    public static final String ALGORITHM = "ES256";
    /** The JDK can produce the raw R||S form JWS needs, so no DER conversion is written by hand. */
    private static final String JCA_ALGORITHM = "SHA256withECDSAinP1363Format";
    private static final int MAX_LENGTH = 8192;
    private static final int SIGNATURE_BYTES = 64;

    private Jws() {}

    public record Parsed(Map<String, Object> header, Map<String, Object> claims, String signingInput, byte[] signature) {}

    public static String sign(Map<String, Object> header, Map<String, Object> claims, PrivateKey key) {
        String signingInput = B64.encode(Json.write(header)) + "." + B64.encode(Json.write(claims));
        try {
            Signature signer = Signature.getInstance(JCA_ALGORITHM);
            signer.initSign(key);
            signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + B64.encode(signer.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    public static Parsed parse(String compact) {
        if (compact == null || compact.isEmpty() || compact.length() > MAX_LENGTH) {
            throw new TokenException("malformed", "The token is missing or too long.");
        }
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3) {
            throw new TokenException("malformed", "The token does not have three parts.");
        }
        try {
            Map<String, Object> header = Json.parseObject(B64.decode(parts[0]));
            Map<String, Object> claims = Json.parseObject(B64.decode(parts[1]));
            byte[] signature = B64.decode(parts[2]);
            return new Parsed(header, claims, parts[0] + "." + parts[1], signature);
        } catch (IllegalArgumentException e) {
            throw new TokenException("malformed", "The token could not be decoded.");
        }
    }

    /**
     * True only if the header names ES256 and the signature matches. The algorithm is never taken
     * from the token as an instruction, which is what makes "alg: none" and key-confusion attacks fail.
     */
    public static boolean verify(Parsed token, PublicKey key) {
        if (!ALGORITHM.equals(token.header().get("alg")) || token.signature().length != SIGNATURE_BYTES) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(JCA_ALGORITHM);
            verifier.initVerify(key);
            verifier.update(token.signingInput().getBytes(StandardCharsets.US_ASCII));
            return verifier.verify(token.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }
}
