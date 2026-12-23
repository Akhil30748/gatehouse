package dev.gatehouse.auth;

import dev.gatehouse.auth.Models.Client;
import dev.gatehouse.auth.Models.RefreshToken;
import dev.gatehouse.auth.Models.User;
import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.B64;
import dev.gatehouse.core.DpopVerifier;
import dev.gatehouse.core.Jws;
import dev.gatehouse.core.RequestAuthenticator;
import dev.gatehouse.core.TokenException;
import dev.gatehouse.core.TokenVerifier;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/** Creates the three kinds of token and checks access tokens presented back to this server. */
@Service
class TokenService {
    private final AuthProperties properties;
    private final KeyService keys;
    private final Stores stores;
    private final Clock clock;
    private final TokenVerifier verifier;
    private final RequestAuthenticator authenticator;

    TokenService(AuthProperties properties, KeyService keys, Stores stores, Clock clock, DpopVerifier dpop) {
        this.properties = properties;
        this.keys = keys;
        this.stores = stores;
        this.clock = clock;
        this.verifier = new TokenVerifier(keys, properties.issuer(), properties.audience(), clock, Duration.ofSeconds(30));
        this.authenticator = new RequestAuthenticator(verifier, dpop);
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    int accessTtl(Client client) {
        return client.accessTtl() > 0 ? client.accessTtl() : properties.accessTtlSeconds();
    }

    /**
     * A short-lived signed token an API can check by itself (RFC 9068).
     *
     * @param grantId     the sign-in this token descends from, so the whole sign-in can be revoked at once
     * @param thumbprint  the client key the token is bound to, or null for a plain bearer token
     */
    String accessToken(String subject, Client client, Set<String> scopes, Set<String> roles, String grantId, String thumbprint) {
        KeyService.SigningKey key = keys.active();
        long now = now();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", properties.issuer());
        claims.put("sub", subject);
        claims.put("aud", properties.audience());
        claims.put("client_id", client.clientId());
        claims.put("scope", String.join(" ", scopes));
        claims.put("roles", List.copyOf(roles));
        claims.put("iat", now);
        claims.put("exp", now + accessTtl(client));
        claims.put("jti", B64.random(16));
        if (grantId != null) {
            claims.put("sid", grantId);
        }
        if (thumbprint != null) {
            claims.put("cnf", Map.of("jkt", thumbprint));
        }
        return Jws.sign(header(TokenVerifier.TOKEN_TYPE, key), claims, key.privateKey());
    }

    /** Tells the client who signed in (OpenID Connect). It is for the client only and never opens an API. */
    String idToken(User user, Client client, Set<String> scopes, String nonce, long authTime) {
        KeyService.SigningKey key = keys.active();
        long now = now();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", properties.issuer());
        claims.put("sub", user.id());
        claims.put("aud", client.clientId());
        claims.put("iat", now);
        claims.put("exp", now + accessTtl(client));
        claims.put("auth_time", authTime);
        if (nonce != null) {
            claims.put("nonce", nonce);
        }
        if (scopes.contains("profile")) {
            claims.put("name", user.displayName());
            claims.put("preferred_username", user.username());
        }
        return Jws.sign(header("JWT", key), claims, key.privateKey());
    }

    /** A long random value with no meaning of its own. Only its hash is stored. */
    String refreshToken(String grantId, Client client, String userId, Set<String> scopes, String thumbprint) {
        String token = B64.random(32);
        stores.saveRefresh(token, new RefreshToken(grantId, client.clientId(), userId, String.join(" ", scopes), thumbprint,
                now() + properties.refreshTtlSeconds(), false, false));
        return token;
    }

    /** Signature, issuer, audience and expiry only. Used where revocation is checked separately. */
    AccessToken verifySignatureAndClaims(String token) {
        return verifier.verify(token);
    }

    /** Full check of a request to one of this server's own protected endpoints, including revocation. */
    AccessToken authenticate(HttpServletRequest request, String path) {
        List<String> proofs = Collections.list(request.getHeaders("DPoP"));
        AccessToken token = authenticator.authenticate(request.getHeader("Authorization"), proofs, request.getMethod(), properties.url(path));
        if (revoked(token)) {
            throw new TokenException("revoked", "The token has been revoked.");
        }
        return token;
    }

    boolean revoked(AccessToken token) {
        return stores.tokenRevoked(token.tokenId()) || stores.grantRevoked(token.grantId());
    }

    private static Map<String, Object> header(String type, KeyService.SigningKey key) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", Jws.ALGORITHM);
        header.put("typ", type);
        header.put("kid", key.keyId());
        return header;
    }
}
