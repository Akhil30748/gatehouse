package dev.gatehouse.core;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * P-256 keys in JWK form (RFC 7517, RFC 7518) and their thumbprints (RFC 7638).
 * Only one curve and one algorithm are supported on purpose: every extra algorithm
 * is another way for a verifier to be talked into the wrong one.
 */
public final class EcKeys {
    private static final ECParameterSpec P256 = p256();
    private static final int COORDINATE_BYTES = 32;

    private EcKeys() {}

    public static KeyPair generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The public key as a JWK with exactly the four required members. */
    public static Map<String, Object> toJwk(ECPublicKey key) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", B64.encode(unsigned(key.getW().getAffineX())));
        jwk.put("y", B64.encode(unsigned(key.getW().getAffineY())));
        return jwk;
    }

    /**
     * Reads a public JWK. The point is checked against the curve equation, because a point that
     * is not on the curve can be used to leak a private key from code that skips this check.
     */
    public static ECPublicKey fromJwk(Map<String, ?> jwk) {
        if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
            throw new TokenException("unsupported_key", "Only EC P-256 keys are accepted.");
        }
        if (jwk.containsKey("d")) {
            throw new TokenException("private_key_sent", "A public key was expected, but private key material was sent.");
        }
        if (!(jwk.get("x") instanceof String xText) || !(jwk.get("y") instanceof String yText)) {
            throw new TokenException("malformed_key", "The key is missing its coordinates.");
        }
        byte[] xBytes;
        byte[] yBytes;
        try {
            xBytes = B64.decode(xText);
            yBytes = B64.decode(yText);
        } catch (IllegalArgumentException e) {
            throw new TokenException("malformed_key", "The key coordinates are not base64url.");
        }
        if (xBytes.length != COORDINATE_BYTES || yBytes.length != COORDINATE_BYTES) {
            throw new TokenException("malformed_key", "The key coordinates have the wrong length.");
        }
        BigInteger x = new BigInteger(1, xBytes);
        BigInteger y = new BigInteger(1, yBytes);
        if (!onCurve(x, y)) {
            throw new TokenException("malformed_key", "The key is not a point on the P-256 curve.");
        }
        try {
            return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
        } catch (GeneralSecurityException e) {
            throw new TokenException("malformed_key", "The key could not be read.");
        }
    }

    /** RFC 7638 thumbprint: SHA-256 over the required members, in alphabetical order, with no spaces. */
    public static String thumbprint(Map<String, ?> jwk) {
        String canonical = "{\"crv\":\"" + jwk.get("crv") + "\",\"kty\":\"" + jwk.get("kty")
                + "\",\"x\":\"" + jwk.get("x") + "\",\"y\":\"" + jwk.get("y") + "\"}";
        return B64.encode(B64.sha256(canonical.getBytes(StandardCharsets.UTF_8)));
    }

    public static PrivateKey privateKey(byte[] pkcs8) {
        try {
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("stored signing key could not be read", e);
        }
    }

    private static boolean onCurve(BigInteger x, BigInteger y) {
        EllipticCurve curve = P256.getCurve();
        BigInteger p = ((ECFieldFp) curve.getField()).getP();
        if (x.signum() < 0 || y.signum() < 0 || x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
            return false;
        }
        BigInteger left = y.multiply(y).mod(p);
        BigInteger right = x.multiply(x).multiply(x).add(curve.getA().multiply(x)).add(curve.getB()).mod(p);
        return left.equals(right);
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[COORDINATE_BYTES];
        int copy = Math.min(raw.length, COORDINATE_BYTES);
        System.arraycopy(raw, raw.length - copy, out, COORDINATE_BYTES - copy, copy);
        return out;
    }

    private static ECParameterSpec p256() {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
