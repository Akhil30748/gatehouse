package dev.gatehouse.gateway;

import dev.gatehouse.gateway.GatewayProperties.Route;
import java.util.ArrayList;
import java.util.List;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

/** Finds the rule for a request. Rules are tried in the order they are written; the first match wins. */
public final class RouteTable {
    public enum Kind { MATCHED, METHOD_NOT_ALLOWED, NO_ROUTE, BAD_PATH }

    public record Match(Kind kind, Route route) {}

    private record Entry(PathPattern pattern, Route route) {}

    private final List<Entry> entries = new ArrayList<>();

    public RouteTable(List<Route> routes) {
        PathPatternParser parser = new PathPatternParser();
        for (Route route : routes) {
            if (route.id() == null || route.path() == null || route.upstream() == null) {
                throw new IllegalArgumentException("Every route needs an id, a path and an upstream.");
            }
            if (!route.open() && !"token".equals(route.access())) {
                throw new IllegalArgumentException("Route " + route.id() + ": access must be \"public\" or \"token\".");
            }
            entries.add(new Entry(parser.parse(route.path()), route));
        }
    }

    public Match match(String method, String rawPath) {
        if (!safe(rawPath)) {
            return new Match(Kind.BAD_PATH, null);
        }
        PathContainer path = PathContainer.parsePath(rawPath);
        boolean pathMatched = false;
        for (Entry entry : entries) {
            if (entry.pattern().matches(path)) {
                pathMatched = true;
                if (entry.route().methods().isEmpty() || entry.route().methods().contains(method)) {
                    return new Match(Kind.MATCHED, entry.route());
                }
            }
        }
        return new Match(pathMatched ? Kind.METHOD_NOT_ALLOWED : Kind.NO_ROUTE, null);
    }

    /**
     * Refuses any path that two servers could read differently: dot segments, doubled or encoded
     * slashes, backslashes, path parameters and encoded control characters. If the gateway decided
     * the rule from one reading and the service behind it acted on another, the rule could be
     * bypassed, so such paths are not forwarded at all.
     */
    static boolean safe(String rawPath) {
        if (rawPath == null || !rawPath.startsWith("/") || rawPath.length() > 2048) {
            return false;
        }
        String lower = rawPath.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("//") || lower.contains("\\") || lower.contains(";") || lower.contains("%2f")
                || lower.contains("%5c") || lower.contains("%2e") || lower.contains("%00") || lower.contains("%25")) {
            return false;
        }
        for (String segment : lower.split("/")) {
            if (segment.equals(".") || segment.equals("..")) {
                return false;
            }
        }
        for (int i = 0; i < rawPath.length(); i++) {
            char c = rawPath.charAt(i);
            if (c <= 0x20 || c >= 0x7f) {
                return false;
            }
        }
        return true;
    }
}
