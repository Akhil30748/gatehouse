package dev.gatehouse.auth;

import dev.gatehouse.auth.Models.User;
import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.TokenException;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/** The read-only and administrative JSON endpoints, and the error shapes for all JSON endpoints. */
final class ApiControllers {
    private ApiControllers() {}

    /** Tells clients and APIs where everything is (RFC 8414) and publishes the public keys (RFC 7517). */
    @RestController
    static class Metadata {
        private final AuthProperties properties;
        private final KeyService keys;

        Metadata(AuthProperties properties, KeyService keys) {
            this.properties = properties;
            this.keys = keys;
        }

        @GetMapping({"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"})
        Map<String, Object> discovery() {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("issuer", properties.issuer());
            doc.put("authorization_endpoint", properties.url("/oauth2/authorize"));
            doc.put("token_endpoint", properties.url("/oauth2/token"));
            doc.put("jwks_uri", properties.url("/oauth2/jwks"));
            doc.put("userinfo_endpoint", properties.url("/oauth2/userinfo"));
            doc.put("revocation_endpoint", properties.url("/oauth2/revoke"));
            doc.put("introspection_endpoint", properties.url("/oauth2/introspect"));
            doc.put("response_types_supported", List.of("code"));
            doc.put("grant_types_supported", List.of("authorization_code", "refresh_token", "client_credentials"));
            doc.put("code_challenge_methods_supported", List.of("S256"));
            doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post", "none"));
            doc.put("scopes_supported", List.copyOf(Pages.SCOPES.keySet()));
            doc.put("subject_types_supported", List.of("public"));
            doc.put("id_token_signing_alg_values_supported", List.of("ES256"));
            doc.put("dpop_signing_alg_values_supported", List.of("ES256"));
            doc.put("authorization_response_iss_parameter_supported", true);
            return doc;
        }

        @GetMapping("/oauth2/jwks")
        ResponseEntity<Map<String, Object>> jwks() {
            return ResponseEntity.ok().cacheControl(CacheControl.maxAge(java.time.Duration.ofSeconds(60)).cachePublic())
                    .body(Map.of("keys", keys.published()));
        }
    }

    /** Endpoints that are themselves protected by an access token. */
    @RestController
    static class Protected {
        private final TokenService tokens;
        private final Stores stores;
        private final KeyService keys;

        Protected(TokenService tokens, Stores stores, KeyService keys) {
            this.tokens = tokens;
            this.stores = stores;
            this.keys = keys;
        }

        @GetMapping("/oauth2/userinfo")
        ResponseEntity<Map<String, Object>> userinfo(HttpServletRequest request) {
            AccessToken token = tokens.authenticate(request, "/oauth2/userinfo");
            if (!token.scopes().contains("openid")) {
                throw new OAuthError(403, "insufficient_scope", "The openid scope is required.");
            }
            User user = stores.userById(token.subject()).orElseThrow(() -> new TokenException("unknown_user", "The user no longer exists."));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("sub", user.id());
            if (token.scopes().contains("profile")) {
                body.put("name", user.displayName());
                body.put("preferred_username", user.username());
                body.put("roles", List.copyOf(user.roles()));
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
        }

        @PostMapping("/oauth2/admin/keys/rotate")
        Map<String, Object> rotate(HttpServletRequest request) {
            AccessToken token = admin(request, "/oauth2/admin/keys/rotate");
            String keyId = keys.rotate();
            stores.audit("key_rotated", token.subject(), token.clientId(), "new signing key " + keyId.substring(0, 8));
            return Map.of("active_key", keyId, "published_keys", keys.published().size());
        }

        @GetMapping("/oauth2/admin/audit")
        ResponseEntity<Map<String, Object>> audit(HttpServletRequest request) {
            admin(request, "/oauth2/admin/audit");
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("events", stores.recentAudit(100)));
        }

        /** The admin scope says the app was allowed to ask; the admin role says the person is one. Both are needed. */
        private AccessToken admin(HttpServletRequest request, String path) {
            AccessToken token = tokens.authenticate(request, path);
            if (!token.scopes().contains("admin") || !token.roles().contains("admin")) {
                throw new OAuthError(403, "insufficient_scope", "The admin scope and the admin role are required.");
            }
            return token;
        }
    }

    @RestControllerAdvice
    static class Errors {
        @ExceptionHandler(OAuthError.class)
        ResponseEntity<Map<String, Object>> oauth(OAuthError e) {
            ResponseEntity.BodyBuilder response = ResponseEntity.status(e.status()).cacheControl(CacheControl.noStore());
            if (e.status() == 401) {
                response.header("WWW-Authenticate", "Basic realm=\"gatehouse\"");
            }
            return response.body(body(e.error(), e.getMessage()));
        }

        @ExceptionHandler(TokenException.class)
        ResponseEntity<Map<String, Object>> token(TokenException e) {
            return ResponseEntity.status(401).cacheControl(CacheControl.noStore())
                    .header("WWW-Authenticate", "DPoP error=\"invalid_token\", algs=\"ES256\"")
                    .body(Map.of("error", "invalid_token", "error_description", e.getMessage(), "reason", e.code()));
        }

        @ExceptionHandler({HttpMediaTypeNotSupportedException.class, HttpRequestMethodNotSupportedException.class})
        ResponseEntity<Map<String, Object>> shape(Exception e) {
            return ResponseEntity.status(400).body(body("invalid_request", "Send a POST with a form-encoded body."));
        }

        @ExceptionHandler(Exception.class)
        ResponseEntity<Map<String, Object>> other(Exception e) throws Exception {
            if (e instanceof org.springframework.web.ErrorResponse) {
                throw e;
            }
            org.slf4j.LoggerFactory.getLogger(Errors.class).error("Unhandled error", e);
            return ResponseEntity.status(500).body(body("server_error", "The server could not complete the request."));
        }

        private static Map<String, Object> body(String error, String description) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("error", error);
            body.put("error_description", description);
            return body;
        }
    }
}
