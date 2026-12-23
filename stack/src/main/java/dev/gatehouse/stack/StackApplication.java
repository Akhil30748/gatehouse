package dev.gatehouse.stack;

import dev.gatehouse.auth.AuthServerApplication;
import dev.gatehouse.demo.DemoApiApplication;
import dev.gatehouse.gateway.GatewayApplication;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Starts all three servers in one process, each on its own port, for local use and for the
 * end-to-end tests. In a real deployment each server runs from its own jar.
 */
public final class StackApplication {
    private StackApplication() {}

    public static void main(String[] args) {
        Stack stack = start(args);
        Runtime.getRuntime().addShutdownHook(new Thread(stack::close));
        System.out.println();
        System.out.println("Gatehouse is running.");
        System.out.println("  Website and gateway   " + stack.gatewayUrl());
        System.out.println("  Authorization server  runs behind the gateway");
        System.out.println("  Notes service         runs behind the gateway");
        System.out.println();
    }

    public static Stack start(String... args) {
        List<ConfigurableApplicationContext> contexts = new ArrayList<>();
        try {
            contexts.add(AuthServerApplication.start(args));
            contexts.add(DemoApiApplication.start(args));
            ConfigurableApplicationContext gateway = GatewayApplication.start(args);
            contexts.add(gateway);
            return new Stack(contexts, gateway.getEnvironment().getProperty("gatehouse.gateway.public-url"));
        } catch (RuntimeException e) {
            contexts.forEach(ConfigurableApplicationContext::close);
            throw e;
        }
    }

    public record Stack(List<ConfigurableApplicationContext> contexts, String gatewayUrl) implements AutoCloseable {
        @Override
        public void close() {
            for (int i = contexts.size() - 1; i >= 0; i--) {
                contexts.get(i).close();
            }
        }
    }
}
