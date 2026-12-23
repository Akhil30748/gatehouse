package dev.gatehouse.core;

import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/** A verified access token. An instance exists only after every check in {@link TokenVerifier} has passed. */
public record AccessToken(
        String subject,
        String clientId,
        Set<String> scopes,
        Set<String> roles,
        String tokenId,
        String grantId,
        long expiresAtSeconds,
        String keyThumbprint,
        Map<String, Object> claims) {

    /** True when the token is bound to a client key and must come with a DPoP proof. */
    public boolean senderConstrained() {
        return keyThumbprint != null;
    }

    public boolean hasScopes(Collection<String> required) {
        return scopes.containsAll(required);
    }

    public boolean hasRoles(Collection<String> required) {
        return roles.containsAll(required);
    }

    /** Splits an OAuth scope string, which is a list separated by single spaces. */
    public static Set<String> parseScopes(String scope) {
        Set<String> out = new LinkedHashSet<>();
        if (scope != null && !scope.isBlank()) {
            out.addAll(Arrays.asList(scope.trim().split(" +")));
        }
        return out;
    }
}
