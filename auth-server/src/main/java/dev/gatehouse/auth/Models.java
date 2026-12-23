package dev.gatehouse.auth;

import java.util.Set;

/** The plain data the stores hand back. */
final class Models {
    private Models() {}

    record User(String id, String username, String displayName, String passwordHash, Set<String> roles, boolean sample) {}

    record Client(String clientId, String name, String secretHash, Set<String> redirectUris, Set<String> grants,
                  Set<String> scopes, boolean dpopRequired, boolean firstParty, int accessTtl) {
        /** A public client, such as a browser app, cannot keep a secret and so has none. */
        boolean isPublic() {
            return secretHash == null;
        }
    }

    record AuthCode(String familyId, String clientId, String userId, String redirectUri, String scope,
                    String challenge, String nonce, long authTime, long expiresAt, boolean used) {}

    record RefreshToken(String familyId, String clientId, String userId, String scope, String jkt,
                        long expiresAt, boolean used, boolean revoked) {}

    record Session(String userId, long authTime) {}
}
