package dev.gatehouse.core;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;

/**
 * Verifies a DPoP proof (RFC 9449).
 *
 * <p>A plain bearer token works for anyone who holds it. A DPoP-bound token also needs a fresh
 * proof signed by the client's private key for this exact request, so a copied token is not enough.
 * The proof is a small JWT that names the HTTP method and URL, carries its own public key, and may
 * be used only once.
 */
public final class DpopVerifier {
    public static final String PROOF_TYPE = "dpop+jwt";

    private final ReplayCache replays;
    private final Clock clock;
    private final long windowSeconds;

    public DpopVerifier(ReplayCache replays, Clock clock, Duration acceptWindow) {
        this.replays = replays;
        this.clock = clock;
        this.windowSeconds = acceptWindow.toSeconds();
    }

    /**
     * Checks the proof for one request and returns the thumbprint of the key that signed it.
     *
     * @param accessToken the token being presented, or null at the token endpoint where there is none yet
     */
    public String verify(String proof, String method, String url, String accessToken) {
        if (proof == null || proof.isBlank()) {
            throw new TokenException("dpop_missing", "This token is bound to a key, so the request needs a DPoP proof.");
        }
        Jws.Parsed token = Jws.parse(proof);
        Map<String, Object> header = token.header();
        if (!PROOF_TYPE.equals(header.get("typ"))) {
            throw new TokenException("dpop_invalid", "The proof has the wrong type.");
        }
        if (!Jws.ALGORITHM.equals(header.get("alg"))) {
            throw new TokenException("dpop_invalid", "The proof must be signed with ES256.");
        }
        if (!(header.get("jwk") instanceof Map<?, ?> rawJwk)) {
            throw new TokenException("dpop_invalid", "The proof does not carry its public key.");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> jwk = (Map<String, Object>) rawJwk;
        if (!Jws.verify(token, EcKeys.fromJwk(jwk))) {
            throw new TokenException("dpop_invalid", "The proof signature does not match its key.");
        }

        Map<String, Object> claims = token.claims();
        if (!(claims.get("htm") instanceof String htm) || !htm.equals(method)) {
            throw new TokenException("dpop_wrong_request", "The proof was made for a different HTTP method.");
        }
        if (!(claims.get("htu") instanceof String htu) || !normalize(htu).equals(normalize(url))) {
            throw new TokenException("dpop_wrong_request", "The proof was made for a different URL.");
        }
        if (!(claims.get("iat") instanceof Number issuedAt)) {
            throw new TokenException("dpop_invalid", "The proof has no creation time.");
        }
        long now = clock.instant().getEpochSecond();
        if (Math.abs(now - issuedAt.longValue()) > windowSeconds) {
            throw new TokenException("dpop_stale", "The proof is too old or too far in the future.");
        }
        if (!(claims.get("jti") instanceof String proofId) || proofId.isEmpty() || proofId.length() > 128) {
            throw new TokenException("dpop_invalid", "The proof has no usable identifier.");
        }
        if (accessToken != null && !B64.constantTimeEquals(B64.sha256(accessToken), claims.get("ath") instanceof String ath ? ath : null)) {
            throw new TokenException("dpop_wrong_token", "The proof was not made for this access token.");
        }

        String thumbprint = EcKeys.thumbprint(jwk);
        // Remember the proof for twice the window, so it stays remembered for as long as it could be accepted.
        long forgetAt = (issuedAt.longValue() + 2 * windowSeconds) * 1000;
        if (!replays.firstUse(thumbprint + ":" + proofId, forgetAt)) {
            throw new TokenException("dpop_replayed", "This proof was already used. Each request needs a new one.");
        }
        return thumbprint;
    }

    /** RFC 9449 compares the URL without query and fragment, with scheme and host in lower case. */
    static String normalize(String url) {
        try {
            URI uri = new URI(url);
            if (uri.getScheme() == null || uri.getHost() == null) {
                throw new TokenException("dpop_wrong_request", "The proof URL is not absolute.");
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            int port = uri.getPort();
            boolean defaultPort = port == -1 || (scheme.equals("http") && port == 80) || (scheme.equals("https") && port == 443);
            String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
            return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port) + path;
        } catch (URISyntaxException e) {
            throw new TokenException("dpop_wrong_request", "The proof URL could not be read.");
        }
    }
}
