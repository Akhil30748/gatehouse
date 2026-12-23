package dev.gatehouse.auth;

/** An error answered in the JSON shape RFC 6749 section 5.2 defines. */
public class OAuthError extends RuntimeException {
    private final int status;
    private final String error;

    public OAuthError(int status, String error, String description) {
        super(description);
        this.status = status;
        this.error = error;
    }

    public static OAuthError invalidRequest(String description) {
        return new OAuthError(400, "invalid_request", description);
    }

    public static OAuthError invalidGrant(String description) {
        return new OAuthError(400, "invalid_grant", description);
    }

    public static OAuthError invalidClient(String description) {
        return new OAuthError(401, "invalid_client", description);
    }

    public static OAuthError invalidScope(String description) {
        return new OAuthError(400, "invalid_scope", description);
    }

    public static OAuthError invalidDpop(String description) {
        return new OAuthError(400, "invalid_dpop_proof", description);
    }

    public int status() {
        return status;
    }

    public String error() {
        return error;
    }
}
