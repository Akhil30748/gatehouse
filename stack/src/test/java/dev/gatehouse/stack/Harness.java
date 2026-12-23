package dev.gatehouse.stack;

import dev.gatehouse.core.B64;
import dev.gatehouse.core.EcKeys;
import dev.gatehouse.core.Json;
import dev.gatehouse.core.Jws;
import dev.gatehouse.core.Pkce;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Starts the real three servers on free ports and talks to them over real HTTP, through the
 * gateway, the way a browser and an app would. Nothing is mocked.
 */
final class Harness {
    static final String PASSWORD = "test-password-1";
    static final String REPORTS_SECRET = "test-reports-secret";
    private static Harness shared;

    final StackApplication.Stack stack;
    final String base;
    final String authDirect;
    final String redirectUri;
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build();

    private Harness() throws IOException {
        int gateway = freePort();
        int auth = freePort();
        int demo = freePort();
        base = "http://localhost:" + gateway;
        authDirect = "http://localhost:" + auth;
        redirectUri = base + "/lab.html";
        stack = StackApplication.start(
                "--gatehouse.gateway.port=" + gateway,
                "--gatehouse.auth.port=" + auth,
                "--gatehouse.demo.port=" + demo,
                "--gatehouse.auth.issuer=" + base,
                "--gatehouse.auth.demo=true",
                "--gatehouse.auth.demo-password=" + PASSWORD,
                "--gatehouse.auth.reports-secret=" + REPORTS_SECRET,
                "--gatehouse.auth.gateway-secret=test-gateway-secret",
                "--gatehouse.auth.password-iterations=1000",
                "--gatehouse.gateway.public-url=" + base,
                "--gatehouse.gateway.issuer=" + base,
                "--gatehouse.gateway.auth-server=" + authDirect,
                "--gatehouse.gateway.api-server=http://localhost:" + demo,
                "--gatehouse.gateway.client-secret=test-gateway-secret",
                "--gatehouse.gateway.lab=true",
                "--gatehouse.gateway.breaker-open-seconds=1",
                "--gatehouse.gateway.sign-in-burst=1000000",
                "--gatehouse.gateway.api-burst=1000000",
                "--gatehouse.gateway.address-burst=1000000",
                "--gatehouse.demo.issuer=" + base,
                "--gatehouse.demo.jwks-uri=" + authDirect + "/oauth2/jwks",
                "--spring.datasource.url=jdbc:h2:mem:e2e-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
    }

    /** One stack for the whole test run; every test uses its own keys, codes and tokens. */
    static synchronized Harness get() {
        if (shared == null) {
            try {
                shared = new Harness();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            Runtime.getRuntime().addShutdownHook(new Thread(shared.stack::close));
        }
        return shared;
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    // ---- plain HTTP

    record Reply(int status, Map<String, List<String>> headers, String body) {
        String header(String name) {
            List<String> values = headers.get(name.toLowerCase());
            return values == null || values.isEmpty() ? null : values.get(0);
        }

        Map<String, Object> json() {
            return Json.parseObject(body.getBytes(StandardCharsets.UTF_8));
        }

        /** The query parameters of the Location header. */
        Map<String, String> redirect() {
            String location = header("location");
            Map<String, String> out = new LinkedHashMap<>();
            if (location != null && location.contains("?")) {
                for (String pair : location.substring(location.indexOf('?') + 1).split("&")) {
                    int eq = pair.indexOf('=');
                    out.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8), URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
                }
            }
            return out;
        }
    }

    Reply send(String method, String url, Map<String, String> headers, String body) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(request::header);
        try {
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            Map<String, List<String>> lower = new HashMap<>();
            response.headers().map().forEach((name, values) -> lower.put(name.toLowerCase(), values));
            return new Reply(response.statusCode(), lower, response.body());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    Reply get(String path) {
        return send("GET", base + path, Map.of(), null);
    }

    Reply postForm(String path, Map<String, String> headers, Map<String, String> form) {
        Map<String, String> all = new HashMap<>(headers);
        all.put("Content-Type", "application/x-www-form-urlencoded");
        return send("POST", base + path, all, encode(form));
    }

    static String encode(Map<String, String> form) {
        StringBuilder out = new StringBuilder();
        form.forEach((name, value) -> out.append(out.length() == 0 ? "" : "&")
                .append(URLEncoder.encode(name, StandardCharsets.UTF_8)).append('=').append(URLEncoder.encode(value, StandardCharsets.UTF_8)));
        return out.toString();
    }

    static String basic(String id, String secret) {
        return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    // ---- a client application with its own DPoP key

    /** What a well-behaved app holds: a key pair that never leaves it, and the tokens it was given. */
    final class App {
        final KeyPair keys = EcKeys.generate();
        String accessToken;
        String refreshToken;
        String idToken;
        Map<String, Object> lastTokenResponse;

        String proof(String method, String url, String accessTokenForHash) {
            return proofAt(method, url, accessTokenForHash, System.currentTimeMillis() / 1000, UUID.randomUUID().toString());
        }

        String proofAt(String method, String url, String accessTokenForHash, long issuedAt, String id) {
            Map<String, Object> header = new LinkedHashMap<>();
            header.put("typ", "dpop+jwt");
            header.put("alg", "ES256");
            header.put("jwk", EcKeys.toJwk((ECPublicKey) keys.getPublic()));
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("jti", id);
            claims.put("htm", method);
            claims.put("htu", url);
            claims.put("iat", issuedAt);
            if (accessTokenForHash != null) {
                claims.put("ath", B64.sha256(accessTokenForHash));
            }
            return Jws.sign(header, claims, keys.getPrivate());
        }

        /** Signs in as a sample user through the real pages and exchanges the code for tokens. */
        App signIn(String username, String scope) {
            Browser browser = new Browser();
            String code = browser.authorize(this, username, scope).redirect().get("code");
            Reply reply = redeem(code, browser.verifier);
            if (reply.status() != 200) {
                throw new AssertionError("token request failed: " + reply.status() + " " + reply.body());
            }
            return this;
        }

        Reply redeem(String code, String verifier) {
            return token(Map.of("grant_type", "authorization_code", "client_id", "lab-spa", "code", code,
                    "redirect_uri", redirectUri, "code_verifier", verifier));
        }

        Reply refresh() {
            return token(Map.of("grant_type", "refresh_token", "client_id", "lab-spa", "refresh_token", refreshToken));
        }

        Reply token(Map<String, String> form) {
            Reply reply = postForm("/oauth2/token", Map.of("DPoP", proof("POST", base + "/oauth2/token", null)), form);
            if (reply.status() == 200) {
                lastTokenResponse = reply.json();
                accessToken = (String) lastTokenResponse.get("access_token");
                idToken = (String) lastTokenResponse.get("id_token");
                if (lastTokenResponse.get("refresh_token") != null) {
                    refreshToken = (String) lastTokenResponse.get("refresh_token");
                }
            }
            return reply;
        }

        /** Calls an API through the gateway the correct way: DPoP scheme plus a fresh proof. */
        Reply call(String method, String path, String jsonBody) {
            Map<String, String> headers = new HashMap<>();
            headers.put("Authorization", "DPoP " + accessToken);
            headers.put("DPoP", proof(method, base + path, accessToken));
            if (jsonBody != null) {
                headers.put("Content-Type", "application/json");
            }
            return send(method, base + path, headers, jsonBody);
        }

        Map<String, Object> claims() {
            return Jws.parse(accessToken).claims();
        }
    }

    // ---- a person's browser

    /** Follows the sign-in pages by hand: reads the hidden fields, keeps cookies, submits the forms. */
    final class Browser {
        final Map<String, String> cookies = new LinkedHashMap<>();
        final String verifier = B64.random(48);
        final String state = B64.random(12);
        final String nonce = B64.random(12);
        Reply lastPage;

        Map<String, String> request(String scope) {
            Map<String, String> query = new LinkedHashMap<>();
            query.put("response_type", "code");
            query.put("client_id", "lab-spa");
            query.put("redirect_uri", redirectUri);
            query.put("scope", scope);
            query.put("state", state);
            query.put("nonce", nonce);
            query.put("code_challenge", Pkce.challenge(verifier));
            query.put("code_challenge_method", "S256");
            return query;
        }

        /** The whole journey: authorize, sign in, allow. Returns the final redirect back to the app. */
        Reply authorize(App app, String username, String scope) {
            Reply page = open("/oauth2/authorize?" + encode(request(scope)));
            if (page.status() == 200 && page.body().contains("action=\"/oauth2/login\"")) {
                page = login(page, username, PASSWORD);
                if (page.status() == 303) {
                    page = open(page.header("location"));
                }
            }
            if (page.status() == 200 && page.body().contains("action=\"/oauth2/consent\"")) {
                page = decide(page, "approve");
            }
            return page;
        }

        Reply open(String pathAndQuery) {
            return remember(send("GET", base + pathAndQuery, cookieHeader(), null));
        }

        Reply login(Reply page, String username, String password) {
            Map<String, String> form = hiddenFields(page.body(), "/oauth2/login");
            form.put("username", username);
            form.put("password", password);
            return submit("/oauth2/login", form);
        }

        Reply decide(Reply page, String decision) {
            Map<String, String> form = hiddenFields(page.body(), "/oauth2/consent");
            form.put("decision", decision);
            return submit("/oauth2/consent", form);
        }

        Reply submit(String path, Map<String, String> form) {
            Map<String, String> headers = new HashMap<>(cookieHeader());
            headers.put("Content-Type", "application/x-www-form-urlencoded");
            return remember(send("POST", base + path, headers, encode(form)));
        }

        Map<String, String> cookieHeader() {
            if (cookies.isEmpty()) {
                return Map.of();
            }
            List<String> pairs = new ArrayList<>();
            cookies.forEach((name, value) -> pairs.add(name + "=" + value));
            return Map.of("Cookie", String.join("; ", pairs));
        }

        private Reply remember(Reply reply) {
            for (String header : reply.headers().getOrDefault("set-cookie", List.of())) {
                String pair = header.split(";", 2)[0];
                int eq = pair.indexOf('=');
                if (pair.substring(eq + 1).isEmpty()) {
                    cookies.remove(pair.substring(0, eq));
                } else {
                    cookies.put(pair.substring(0, eq), pair.substring(eq + 1));
                }
            }
            lastPage = reply;
            return reply;
        }
    }

    /** The hidden inputs of the first form that posts to the given address. */
    static Map<String, String> hiddenFields(String html, String action) {
        int start = html.indexOf("action=\"" + action + "\"");
        if (start < 0) {
            throw new AssertionError("no form posting to " + action + " in: " + html);
        }
        String form = html.substring(start, html.indexOf("</form>", start));
        Map<String, String> fields = new LinkedHashMap<>();
        Matcher matcher = Pattern.compile("<input type=\"hidden\" name=\"([^\"]*)\" value=\"([^\"]*)\">").matcher(form);
        while (matcher.find()) {
            fields.put(matcher.group(1), unescape(matcher.group(2)));
        }
        return fields;
    }

    static String unescape(String html) {
        return html.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
    }
}
