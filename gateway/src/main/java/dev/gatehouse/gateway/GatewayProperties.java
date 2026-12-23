package dev.gatehouse.gateway;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** The gateway's settings. The route table lives in gateway.yml, so policy can be read in one place. */
@ConfigurationProperties("gatehouse.gateway")
public record GatewayProperties(
        @DefaultValue("http://localhost:9000") String publicUrl,
        @DefaultValue("http://localhost:9000") String issuer,
        @DefaultValue("gatehouse-api") String audience,
        @DefaultValue("http://localhost:9001") String authServer,
        @DefaultValue("http://localhost:9002") String apiServer,
        @DefaultValue("10") int jwksRefetchSeconds,
        @DefaultValue("gateway") String clientId,
        @DefaultValue("") String clientSecret,
        @DefaultValue("false") boolean lab,
        @DefaultValue("5") int breakerFailures,
        @DefaultValue("8") int breakerOpenSeconds,
        @DefaultValue("5") int upstreamTimeoutSeconds,
        @DefaultValue("300") int addressBurst,
        @DefaultValue("100") double addressPerSecond,
        List<Route> routes) {

    public GatewayProperties {
        routes = routes == null ? List.of() : List.copyOf(routes);
    }

    /**
     * One rule: which requests it covers, what the caller must hold, and where the request goes.
     *
     * @param access     "public" lets anyone through; "token" requires a valid access token
     * @param introspect ask the authorization server on every request whether the token was revoked
     */
    public record Route(
            String id,
            String path,
            List<String> methods,
            String upstream,
            @DefaultValue("token") String access,
            List<String> scopes,
            List<String> roles,
            @DefaultValue("false") boolean introspect,
            @DefaultValue("40") int burst,
            @DefaultValue("10") double perSecond) {

        public Route {
            methods = methods == null ? List.of() : List.copyOf(methods);
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
            roles = roles == null ? List.of() : List.copyOf(roles);
        }

        public boolean open() {
            return "public".equals(access);
        }
    }
}
