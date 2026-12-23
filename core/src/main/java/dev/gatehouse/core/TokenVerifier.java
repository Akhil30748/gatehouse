package dev.gatehouse.core;

import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verifies a JWT access token (RFC 9068) without calling the authorization server.
 *
 * <p>The order of checks matters. The signature is verified before any claim is read,
 * and every check must pass; there is no "mostly valid" token.
 */
public final class TokenVerifier {
    /** Finds a verification key by its id, or returns null when the id is unknown. */
    public interface KeyLookup {
        PublicKey find(String keyId);
    }

    public static final String TOKEN_TYPE = "at+jwt";

    private final KeyLookup keys;
    private final String issuer;
    private final String audience;
    private final Clock clock;
    private final long skewSeconds;

    public TokenVerifier(KeyLookup keys, String issuer, String audience, Clock clock, Duration allowedClockSkew) {
        this.keys = keys;
        this.issuer = issuer;
        this.audience = audience;
        this.clock = clock;
        this.skewSeconds = allowedClockSkew.toSeconds();
    }

    public AccessToken verify(String compact) {
        Jws.Parsed token = Jws.parse(compact);
        Map<String, Object> header = token.header();

        if (!Jws.ALGORITHM.equals(header.get("alg"))) {
            throw new TokenException("bad_algorithm", "The token must be signed with ES256. Unsigned tokens and other algorithms are refused.");
        }
        if (!TOKEN_TYPE.equals(header.get("typ"))) {
            throw new TokenException("wrong_type", "This is not an access token. Other token kinds cannot be used to call an API.");
        }
        if (!(header.get("kid") instanceof String keyId) || keyId.length() > 64) {
            throw new TokenException("unknown_key", "The token does not say which key signed it.");
        }
        PublicKey key = keys.find(keyId);
        if (key == null) {
            throw new TokenException("unknown_key", "The token was signed with a key this server does not know.");
        }
        if (!Jws.verify(token, key)) {
            throw new TokenException("bad_signature", "The signature does not match. The token was changed or was not issued by the authorization server.");
        }

        Map<String, Object> claims = token.claims();
        long now = clock.instant().getEpochSecond();
        if (!issuer.equals(claims.get("iss"))) {
            throw new TokenException("wrong_issuer", "The token came from a different issuer.");
        }
        if (!audienceMatches(claims.get("aud"))) {
            throw new TokenException("wrong_audience", "The token was issued for a different API.");
        }
        long expiresAt = number(claims, "exp");
        if (expiresAt <= now - skewSeconds) {
            throw new TokenException("expired", "The token has expired.");
        }
        if (claims.containsKey("nbf") && number(claims, "nbf") > now + skewSeconds) {
            throw new TokenException("not_yet_valid", "The token is not valid yet.");
        }
        if (claims.containsKey("iat") && number(claims, "iat") > now + skewSeconds) {
            throw new TokenException("not_yet_valid", "The token claims to be issued in the future.");
        }
        if (!(claims.get("sub") instanceof String subject) || subject.isEmpty()) {
            throw new TokenException("malformed", "The token has no subject.");
        }
        if (!(claims.get("jti") instanceof String tokenId) || tokenId.isEmpty()) {
            throw new TokenException("malformed", "The token has no identifier.");
        }

        String thumbprint = null;
        if (claims.get("cnf") instanceof Map<?, ?> confirmation) {
            if (!(confirmation.get("jkt") instanceof String jkt) || jkt.isEmpty()) {
                throw new TokenException("malformed", "The token has an unreadable key binding.");
            }
            thumbprint = jkt;
        }
        String scope = claims.get("scope") instanceof String s ? s : "";
        String clientId = claims.get("client_id") instanceof String c ? c : "";
        String grantId = claims.get("sid") instanceof String g ? g : null;
        return new AccessToken(subject, clientId, AccessToken.parseScopes(scope), strings(claims.get("roles")),
                tokenId, grantId, expiresAt, thumbprint, Map.copyOf(claims));
    }

    private boolean audienceMatches(Object claim) {
        if (claim instanceof String single) {
            return audience.equals(single);
        }
        return claim instanceof List<?> many && many.contains(audience);
    }

    private static long number(Map<String, Object> claims, String name) {
        if (claims.get(name) instanceof Number n) {
            return n.longValue();
        }
        throw new TokenException("malformed", "The token is missing a valid \"" + name + "\" claim.");
    }

    private static Set<String> strings(Object claim) {
        Set<String> out = new LinkedHashSet<>();
        if (claim instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof String s) {
                    out.add(s);
                }
            }
        }
        return out;
    }
}
