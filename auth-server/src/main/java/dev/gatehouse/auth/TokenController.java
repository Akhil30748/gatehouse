package dev.gatehouse.auth;

import static dev.gatehouse.auth.ClientAuthenticator.single;

import dev.gatehouse.auth.Models.AuthCode;
import dev.gatehouse.auth.Models.Client;
import dev.gatehouse.auth.Models.RefreshToken;
import dev.gatehouse.auth.Models.User;
import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.DpopVerifier;
import dev.gatehouse.core.Pkce;
import dev.gatehouse.core.TokenException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The token endpoint (RFC 6749), revocation (RFC 7009) and introspection (RFC 7662). */
@RestController
class TokenController {
    private final ClientAuthenticator clients;
    private final Stores stores;
    private final TokenService tokens;
    private final DpopVerifier dpop;
    private final AuthProperties properties;
    private final Clock clock;

    TokenController(ClientAuthenticator clients, Stores stores, TokenService tokens, DpopVerifier dpop, AuthProperties properties, Clock clock) {
        this.clients = clients;
        this.stores = stores;
        this.tokens = tokens;
        this.dpop = dpop;
        this.properties = properties;
        this.clock = clock;
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    @PostMapping(value = "/oauth2/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<Map<String, Object>> token(@RequestParam MultiValueMap<String, String> form, HttpServletRequest request) {
        if (request.getQueryString() != null) {
            throw OAuthError.invalidRequest("Token requests must put their parameters in the body, never in the URL.");
        }
        Client client = clients.authenticate(request, form);
        String grant = single(form, "grant_type");
        if (grant == null) {
            throw OAuthError.invalidRequest("grant_type is required.");
        }
        if (!Set.of("authorization_code", "refresh_token", "client_credentials").contains(grant)) {
            throw new OAuthError(400, "unsupported_grant_type", "This server supports authorization_code, refresh_token and client_credentials.");
        }
        if (!client.grants().contains(grant)) {
            throw new OAuthError(400, "unauthorized_client", "This client is not allowed to use the " + grant + " grant.");
        }
        String thumbprint = proofThumbprint(request, client);
        Map<String, Object> body = switch (grant) {
            case "authorization_code" -> redeemCode(client, form, thumbprint);
            case "refresh_token" -> rotateRefresh(client, form, thumbprint);
            default -> clientCredentials(client, form, thumbprint);
        };
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).header("Pragma", "no-cache").body(body);
    }

    private Map<String, Object> redeemCode(Client client, MultiValueMap<String, String> form, String thumbprint) {
        String code = required(form, "code");
        String redirectUri = required(form, "redirect_uri");
        String verifier = required(form, "code_verifier");

        AuthCode row = stores.code(code).orElseThrow(() -> OAuthError.invalidGrant("The authorization code is not valid."));
        if (!row.clientId().equals(client.clientId())) {
            throw OAuthError.invalidGrant("The authorization code is not valid.");
        }
        if (row.used()) {
            throw codeReplayed(row, client);
        }
        if (row.expiresAt() <= now()) {
            throw OAuthError.invalidGrant("The authorization code has expired.");
        }
        if (!row.redirectUri().equals(redirectUri)) {
            throw OAuthError.invalidGrant("redirect_uri does not match the one used to start the sign-in.");
        }
        if (!Pkce.matches(verifier, row.challenge())) {
            stores.audit("pkce_failed", row.userId(), client.clientId(), "code_verifier did not match the challenge");
            throw OAuthError.invalidGrant("code_verifier does not match the code_challenge sent when the sign-in started.");
        }
        if (!stores.claimCode(code)) {
            throw codeReplayed(row, client);
        }

        User user = stores.userById(row.userId()).orElseThrow(() -> OAuthError.invalidGrant("The user no longer exists."));
        Set<String> scopes = AccessToken.parseScopes(row.scope());
        Map<String, Object> body = tokenResponse(tokens.accessToken(user.id(), client, scopes, user.roles(), row.familyId(), thumbprint),
                client, scopes, thumbprint);
        if (client.grants().contains("refresh_token")) {
            body.put("refresh_token", tokens.refreshToken(row.familyId(), client, user.id(), scopes, thumbprint));
        }
        if (scopes.contains("openid")) {
            body.put("id_token", tokens.idToken(user, client, scopes, row.nonce(), row.authTime()));
        }
        stores.audit("tokens_issued", user.username(), client.clientId(), "authorization_code" + (thumbprint != null ? ", key-bound" : ""));
        return body;
    }

    /**
     * A code used twice means someone other than the real client has it. Everything already
     * issued from that sign-in is revoked, as RFC 6749 section 4.1.2 recommends.
     */
    private OAuthError codeReplayed(AuthCode row, Client client) {
        stores.revokeGrant(row.familyId(), now() + properties.refreshTtlSeconds());
        stores.audit("code_replayed", row.userId(), client.clientId(), "authorization code used twice; sign-in revoked");
        return OAuthError.invalidGrant("The authorization code was already used. The tokens issued from it have been revoked.");
    }

    private Map<String, Object> rotateRefresh(Client client, MultiValueMap<String, String> form, String thumbprint) {
        String presented = required(form, "refresh_token");
        RefreshToken row = stores.refresh(presented).orElseThrow(() -> OAuthError.invalidGrant("The refresh token is not valid."));
        if (!row.clientId().equals(client.clientId())) {
            throw OAuthError.invalidGrant("The refresh token is not valid.");
        }
        if (row.revoked()) {
            throw OAuthError.invalidGrant("The refresh token has been revoked. Sign in again.");
        }
        if (row.used()) {
            throw refreshReused(row, client);
        }
        if (row.expiresAt() <= now()) {
            throw OAuthError.invalidGrant("The refresh token has expired. Sign in again.");
        }
        if (row.jkt() != null && !row.jkt().equals(thumbprint)) {
            stores.audit("refresh_wrong_key", row.userId(), client.clientId(), "refresh token presented with a different key");
            throw OAuthError.invalidDpop("This refresh token is bound to a different key.");
        }
        Set<String> granted = AccessToken.parseScopes(row.scope());
        Set<String> scopes = granted;
        String requested = single(form, "scope");
        if (requested != null && !requested.isBlank()) {
            scopes = AccessToken.parseScopes(requested);
            if (!granted.containsAll(scopes)) {
                throw OAuthError.invalidScope("A refresh can ask for fewer scopes, never for more.");
            }
        }
        if (!stores.claimRefresh(presented)) {
            throw refreshReused(row, client);
        }
        User user = stores.userById(row.userId()).orElseThrow(() -> OAuthError.invalidGrant("The user no longer exists."));
        Map<String, Object> body = tokenResponse(tokens.accessToken(user.id(), client, scopes, user.roles(), row.familyId(), row.jkt()),
                client, scopes, row.jkt());
        body.put("refresh_token", tokens.refreshToken(row.familyId(), client, user.id(), granted, row.jkt()));
        stores.audit("tokens_refreshed", user.username(), client.clientId(), "refresh token rotated");
        return body;
    }

    /**
     * Every refresh token works once. If a used one comes back, either the real client or a thief
     * is holding a stale copy, and the server cannot tell which, so the whole sign-in ends.
     */
    private OAuthError refreshReused(RefreshToken row, Client client) {
        stores.revokeGrant(row.familyId(), now() + properties.refreshTtlSeconds());
        stores.audit("refresh_reused", row.userId(), client.clientId(), "used refresh token presented again; sign-in revoked");
        return OAuthError.invalidGrant("This refresh token was already used. The sign-in has been ended for safety; sign in again.");
    }

    private Map<String, Object> clientCredentials(Client client, MultiValueMap<String, String> form, String thumbprint) {
        if (client.isPublic()) {
            throw new OAuthError(400, "unauthorized_client", "Only clients with a secret can use client_credentials.");
        }
        Set<String> scopes = client.scopes();
        String requested = single(form, "scope");
        if (requested != null && !requested.isBlank()) {
            scopes = AccessToken.parseScopes(requested);
            if (!client.scopes().containsAll(scopes)) {
                throw OAuthError.invalidScope("This client is not allowed one of the requested scopes.");
            }
        }
        stores.audit("tokens_issued", client.clientId(), client.clientId(), "client_credentials");
        return tokenResponse(tokens.accessToken(client.clientId(), client, scopes, Set.of("service"), null, thumbprint), client, scopes, thumbprint);
    }

    private Map<String, Object> tokenResponse(String accessToken, Client client, Set<String> scopes, String thumbprint) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", accessToken);
        body.put("token_type", thumbprint != null ? "DPoP" : "Bearer");
        body.put("expires_in", tokens.accessTtl(client));
        body.put("scope", String.join(" ", scopes));
        return body;
    }

    /** Returns the thumbprint of the key that signed the DPoP proof, or null when the request has no proof. */
    private String proofThumbprint(HttpServletRequest request, Client client) {
        List<String> proofs = Collections.list(request.getHeaders("DPoP"));
        if (proofs.isEmpty()) {
            if (client.dpopRequired()) {
                throw OAuthError.invalidDpop("This client must send a DPoP proof with every token request.");
            }
            return null;
        }
        if (proofs.size() > 1) {
            throw OAuthError.invalidDpop("Only one DPoP proof may be sent.");
        }
        try {
            return dpop.verify(proofs.get(0), "POST", properties.url("/oauth2/token"), null);
        } catch (TokenException e) {
            stores.audit("dpop_rejected", null, client.clientId(), e.code());
            throw OAuthError.invalidDpop(e.getMessage());
        }
    }

    /** Always answers 200, even for an unknown token, so the endpoint cannot be used to test guesses. */
    @PostMapping(value = "/oauth2/revoke", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<Void> revoke(@RequestParam MultiValueMap<String, String> form, HttpServletRequest request) {
        Client client = clients.authenticate(request, form);
        String token = required(form, "token");
        RefreshToken refresh = stores.refresh(token).orElse(null);
        if (refresh != null) {
            if (refresh.clientId().equals(client.clientId())) {
                stores.revokeGrant(refresh.familyId(), now() + properties.refreshTtlSeconds());
                stores.audit("grant_revoked", refresh.userId(), client.clientId(), "refresh token revoked by client");
            }
        } else {
            try {
                AccessToken access = tokens.verifySignatureAndClaims(token);
                if (access.clientId().equals(client.clientId())) {
                    stores.revokeToken(access.tokenId(), access.expiresAtSeconds());
                    stores.audit("token_revoked", access.subject(), client.clientId(), "access token revoked by client");
                }
            } catch (TokenException ignored) {
                // Not a token of ours, or already expired. There is nothing to revoke.
            }
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).build();
    }

    /**
     * Lets a trusted server ask "is this token still good right now?". A signed token stays valid
     * until it expires unless someone asks here, which is why sensitive routes do ask.
     */
    @PostMapping(value = "/oauth2/introspect", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<Map<String, Object>> introspect(@RequestParam MultiValueMap<String, String> form, HttpServletRequest request) {
        Client client = clients.authenticate(request, form);
        if (client.isPublic() || !client.grants().contains("introspect")) {
            throw new OAuthError(403, "access_denied", "This client may not introspect tokens.");
        }
        String token = required(form, "token");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", false);
        try {
            AccessToken access = tokens.verifySignatureAndClaims(token);
            if (!tokens.revoked(access)) {
                body.put("active", true);
                body.put("sub", access.subject());
                body.put("client_id", access.clientId());
                body.put("scope", String.join(" ", access.scopes()));
                body.put("exp", access.expiresAtSeconds());
                body.put("jti", access.tokenId());
                body.put("token_type", access.senderConstrained() ? "DPoP" : "Bearer");
                if (access.senderConstrained()) {
                    body.put("cnf", Map.of("jkt", access.keyThumbprint()));
                }
            }
        } catch (TokenException ignored) {
            // Any failure means "not active". The caller is not told why.
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static String required(MultiValueMap<String, String> form, String name) {
        String value = single(form, name);
        if (value == null || value.isEmpty()) {
            throw OAuthError.invalidRequest(name + " is required.");
        }
        return value;
    }
}
