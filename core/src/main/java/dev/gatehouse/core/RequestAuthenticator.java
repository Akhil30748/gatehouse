package dev.gatehouse.core;

import java.util.List;

/**
 * Authenticates one HTTP request from its Authorization and DPoP headers.
 *
 * <p>Used by every server that accepts access tokens, so the rules cannot drift apart:
 * a key-bound token must arrive with the DPoP scheme and a matching proof, and an
 * unbound token must not pretend to be bound.
 */
public final class RequestAuthenticator {
    private final TokenVerifier tokens;
    private final DpopVerifier proofs;

    public RequestAuthenticator(TokenVerifier tokens, DpopVerifier proofs) {
        this.tokens = tokens;
        this.proofs = proofs;
    }

    public AccessToken authenticate(String authorization, List<String> dpopHeaders, String method, String url) {
        if (authorization == null || authorization.isBlank()) {
            throw new TokenException("no_token", "No access token was sent.");
        }
        int space = authorization.indexOf(' ');
        if (space <= 0) {
            throw new TokenException("bad_scheme", "The Authorization header must be \"Bearer <token>\" or \"DPoP <token>\".");
        }
        String scheme = authorization.substring(0, space);
        String compact = authorization.substring(space + 1).trim();
        boolean dpopScheme = scheme.equalsIgnoreCase("DPoP");
        if (!dpopScheme && !scheme.equalsIgnoreCase("Bearer")) {
            throw new TokenException("bad_scheme", "The Authorization header must be \"Bearer <token>\" or \"DPoP <token>\".");
        }

        AccessToken token = tokens.verify(compact);

        if (!token.senderConstrained()) {
            if (dpopScheme) {
                throw new TokenException("dpop_invalid", "This token is not bound to a key, so it cannot be sent with the DPoP scheme.");
            }
            return token;
        }
        // From here on the token is bound to a key. Holding the token alone must not be enough.
        if (!dpopScheme) {
            throw new TokenException("dpop_missing", "This token is bound to a key. It must be sent with the DPoP scheme and a proof.");
        }
        if (dpopHeaders == null || dpopHeaders.isEmpty()) {
            throw new TokenException("dpop_missing", "This token is bound to a key, so the request needs a DPoP proof.");
        }
        if (dpopHeaders.size() > 1) {
            throw new TokenException("dpop_invalid", "Only one DPoP proof may be sent.");
        }
        String thumbprint = proofs.verify(dpopHeaders.get(0), method, url, compact);
        if (!B64.constantTimeEquals(thumbprint, token.keyThumbprint())) {
            throw new TokenException("dpop_wrong_key", "The proof was signed by a different key than the one this token is bound to.");
        }
        return token;
    }
}
