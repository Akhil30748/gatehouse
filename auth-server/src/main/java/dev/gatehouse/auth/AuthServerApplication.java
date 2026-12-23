package dev.gatehouse.auth;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.scheduling.annotation.EnableScheduling;

/** The authorization server: it signs people and services in and issues the tokens that prove it. */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class AuthServerApplication {
    public static void main(String[] args) {
        start(args);
    }

    /** Each Gatehouse server reads its own settings file, so several can run in one process. */
    public static ConfigurableApplicationContext start(String... args) {
        return new SpringApplicationBuilder(AuthServerApplication.class)
                .properties("spring.config.name=auth")
                .run(args);
    }
}
