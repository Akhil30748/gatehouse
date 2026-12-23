package dev.gatehouse.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("gatehouse.auth")
public record AuthProperties(
        @DefaultValue("http://localhost:9000") String issuer,
        @DefaultValue("gatehouse-api") String audience,
        @DefaultValue("300") int accessTtlSeconds,
        @DefaultValue("1209600") int refreshTtlSeconds,
        @DefaultValue("60") int codeTtlSeconds,
        @DefaultValue("3600") int sessionTtlSeconds,
        @DefaultValue("600000") int passwordIterations,
        @DefaultValue("false") boolean demo,
        @DefaultValue("") String demoPassword,
        @DefaultValue("") String gatewaySecret,
        @DefaultValue("") String reportsSecret,
        @DefaultValue("") String adminUser,
        @DefaultValue("") String adminPassword) {

    public boolean secureCookies() {
        return issuer.startsWith("https://");
    }

    public String url(String path) {
        return issuer + path;
    }
}
