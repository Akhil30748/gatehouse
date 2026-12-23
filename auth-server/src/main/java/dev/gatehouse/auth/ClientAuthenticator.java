package dev.gatehouse.auth;

import dev.gatehouse.auth.Models.Client;
import dev.gatehouse.core.B64;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.springframework.stereotype.Component;
import org.springframework.util.MultiValueMap;

/**
 * Works out which client is calling the token, revocation or introspection endpoint.
 *
 * <p>A confidential client proves itself with its secret, in a Basic header or in the form body
 * but not both. A public client has no secret, so it only names itself; what protects it is PKCE
 * and, when required, a DPoP key.
 */
@Component
class ClientAuthenticator {
    private final Stores stores;

    ClientAuthenticator(Stores stores) {
        this.stores = stores;
    }

    Client authenticate(HttpServletRequest request, MultiValueMap<String, String> form) {
        String clientId = single(form, "client_id");
        String secret = single(form, "client_secret");
        String header = request.getHeader("Authorization");

        if (header != null && header.regionMatches(true, 0, "Basic ", 0, 6)) {
            if (secret != null) {
                throw OAuthError.invalidRequest("Send the client secret in the header or in the body, not both.");
            }
            String[] pair = decodeBasic(header.substring(6).trim());
            if (clientId != null && !clientId.equals(pair[0])) {
                throw OAuthError.invalidRequest("The client_id in the body does not match the Authorization header.");
            }
            clientId = pair[0];
            secret = pair[1];
        }
        if (clientId == null || clientId.isEmpty()) {
            throw OAuthError.invalidClient("No client was identified.");
        }
        Client client = stores.client(clientId).orElse(null);
        // Hash whatever was sent even for an unknown client, so the two failures take the same time.
        String presented = secretHash(secret == null ? "" : secret);
        if (client == null) {
            throw OAuthError.invalidClient("Client authentication failed.");
        }
        if (client.isPublic()) {
            if (secret != null) {
                throw OAuthError.invalidClient("This client is public and must not send a secret.");
            }
            return client;
        }
        if (secret == null || !B64.constantTimeEquals(presented, client.secretHash())) {
            throw OAuthError.invalidClient("Client authentication failed.");
        }
        return client;
    }

    /** Client secrets are long random strings, so one SHA-256 is enough to store them safely. */
    static String secretHash(String secret) {
        return B64.encode(B64.sha256(secret.getBytes(StandardCharsets.UTF_8)));
    }

    /** OAuth parameters must not be repeated; a repeated one is treated as an attack on parsing differences. */
    static String single(MultiValueMap<String, String> form, String name) {
        List<String> values = form.get(name);
        if (values == null || values.isEmpty()) {
            return null;
        }
        if (values.size() > 1) {
            throw OAuthError.invalidRequest("The parameter \"" + name + "\" was sent more than once.");
        }
        return values.get(0);
    }

    private static String[] decodeBasic(String encoded) {
        try {
            String text = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
            int colon = text.indexOf(':');
            if (colon <= 0) {
                throw OAuthError.invalidClient("The Authorization header is not valid Basic credentials.");
            }
            // RFC 6749 section 2.3.1: both halves are form-encoded before they are joined.
            return new String[] {
                URLDecoder.decode(text.substring(0, colon), StandardCharsets.UTF_8),
                URLDecoder.decode(text.substring(colon + 1), StandardCharsets.UTF_8)
            };
        } catch (IllegalArgumentException e) {
            throw OAuthError.invalidClient("The Authorization header is not valid Basic credentials.");
        }
    }
}
