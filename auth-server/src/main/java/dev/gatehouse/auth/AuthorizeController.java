package dev.gatehouse.auth;

import dev.gatehouse.auth.Models.AuthCode;
import dev.gatehouse.auth.Models.Client;
import dev.gatehouse.auth.Models.Session;
import dev.gatehouse.auth.Models.User;
import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.B64;
import dev.gatehouse.core.Pkce;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Controller;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The authorization endpoint: the pages a person sees when an app asks to act for them.
 *
 * <p>The rule that shapes this class comes from RFC 6749 section 4.1.2.1. Until the client and
 * its redirect address are both proven valid, nothing may be sent to that address, not even an
 * error, or the server becomes a tool for redirecting people to an attacker's site.
 */
@Controller
class AuthorizeController {
    static final String SESSION_COOKIE = "GH_SESSION";
    static final String CSRF_COOKIE = "GH_CSRF";
    static final List<String> PARAMETERS = List.of("response_type", "client_id", "redirect_uri", "scope", "state",
            "code_challenge", "code_challenge_method", "nonce", "prompt");

    /** A sign-in request that has passed every check. */
    record AuthRequest(Client client, String redirectUri, Set<String> scopes, String state, String challenge,
                       String nonce, boolean forceConsent, Map<String, String> parameters) {}

    /** A problem that must be shown on a page here, because the redirect address cannot be trusted. */
    static class PageError extends RuntimeException {
        PageError(String message) {
            super(message);
        }
    }

    /** A problem that is safe to report back to the client's redirect address. */
    static class RedirectError extends RuntimeException {
        final String redirectUri;
        final String state;
        final String error;

        RedirectError(String redirectUri, String state, String error, String description) {
            super(description);
            this.redirectUri = redirectUri;
            this.state = state;
            this.error = error;
        }
    }

    private final Stores stores;
    private final AuthProperties properties;
    private final PasswordHasher hasher;
    private final LoginThrottle throttle;
    private final Clock clock;

    AuthorizeController(Stores stores, AuthProperties properties, PasswordHasher hasher, LoginThrottle throttle, Clock clock) {
        this.stores = stores;
        this.properties = properties;
        this.hasher = hasher;
        this.throttle = throttle;
        this.clock = clock;
    }

    @GetMapping("/oauth2/authorize")
    void authorize(@RequestParam MultiValueMap<String, String> query, HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            AuthRequest auth = validate(query);
            Session session = session(request);
            if (session == null) {
                loginPage(auth, request, response, null, 200);
                return;
            }
            proceed(auth, session, request, response);
        } catch (PageError e) {
            html(response, 400, Pages.error("This sign-in link is not valid", e.getMessage()));
        } catch (RedirectError e) {
            redirectWithError(response, e);
        }
    }

    @PostMapping("/oauth2/login")
    void login(@RequestParam MultiValueMap<String, String> form, HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            AuthRequest auth = validate(form);
            if (!csrfValid(form, request)) {
                loginPage(auth, request, response, "This form expired. Please try again.", 400);
                return;
            }
            String username = text(form, "username").trim().toLowerCase(java.util.Locale.ROOT);
            char[] password = text(form, "password").toCharArray();
            if (throttle.locked(username)) {
                stores.audit("login_locked", username, auth.client().clientId(), "too many failed attempts");
                loginPage(auth, request, response, "Too many failed attempts. Wait a minute and try again.", 429);
                return;
            }
            User user = stores.userByName(username).orElse(null);
            boolean ok;
            if (user == null) {
                hasher.burn(password);
                ok = false;
            } else {
                ok = hasher.matches(password, user.passwordHash());
            }
            if (!ok) {
                throttle.failed(username);
                stores.audit("login_failed", username, auth.client().clientId(), "wrong username or password");
                // One message for both cases, so the page does not reveal which usernames exist.
                loginPage(auth, request, response, "That username and password do not match.", 401);
                return;
            }
            throttle.succeeded(username);
            // A fresh session id on every sign-in, so an id planted before login is never promoted.
            String sessionId = stores.createSession(user.id(), properties.sessionTtlSeconds());
            cookie(response, SESSION_COOKIE, sessionId, "Lax", properties.sessionTtlSeconds());
            stores.audit("login", user.username(), auth.client().clientId(), "signed in");
            response.setStatus(303);
            response.setHeader("Location", "/oauth2/authorize?" + query(auth.parameters()));
        } catch (PageError e) {
            html(response, 400, Pages.error("This sign-in link is not valid", e.getMessage()));
        } catch (RedirectError e) {
            redirectWithError(response, e);
        }
    }

    @PostMapping("/oauth2/consent")
    void consent(@RequestParam MultiValueMap<String, String> form, HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            AuthRequest auth = validate(form);
            Session session = session(request);
            if (session == null) {
                loginPage(auth, request, response, "Your session ended. Please sign in again.", 401);
                return;
            }
            User user = stores.userById(session.userId()).orElseThrow(() -> new PageError("The account no longer exists."));
            if (!csrfValid(form, request)) {
                html(response, 400, Pages.error("This form expired", "Go back to the app and start the sign-in again."));
                return;
            }
            if (!"approve".equals(text(form, "decision"))) {
                stores.audit("consent_denied", user.username(), auth.client().clientId(), "the user refused access");
                throw new RedirectError(auth.redirectUri(), auth.state(), "access_denied", "The user did not allow access.");
            }
            Set<String> granted = grantable(auth, user);
            stores.saveConsent(user.id(), auth.client().clientId(), granted);
            issueCode(auth, user, session, granted, response);
        } catch (PageError e) {
            html(response, 400, Pages.error("This sign-in link is not valid", e.getMessage()));
        } catch (RedirectError e) {
            redirectWithError(response, e);
        }
    }

    /** Ends the browser session. Only this site's own pages may call it. */
    @PostMapping("/oauth2/logout")
    void logout(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin == null || !properties.issuer().equals(origin)) {
            response.setStatus(403);
            return;
        }
        String id = cookieValue(request, SESSION_COOKIE);
        if (id != null) {
            stores.deleteSession(id);
        }
        cookie(response, SESSION_COOKIE, "", "Lax", 0);
        response.setStatus(204);
    }

    private void proceed(AuthRequest auth, Session session, HttpServletRequest request, HttpServletResponse response) throws IOException {
        User user = stores.userById(session.userId()).orElseThrow(() -> new PageError("The account no longer exists."));
        Set<String> granted = grantable(auth, user);
        boolean alreadyAllowed = stores.consent(user.id(), auth.client().clientId()).containsAll(granted);
        if (!auth.client().firstParty() && (auth.forceConsent() || !alreadyAllowed)) {
            html(response, 200, Pages.consent(auth, user, granted, csrfToken(request, response)));
            return;
        }
        issueCode(auth, user, session, granted, response);
    }

    /** What this person may actually hand to the app: the requested scopes minus any their role does not allow. */
    private Set<String> grantable(AuthRequest auth, User user) {
        Set<String> granted = new LinkedHashSet<>(auth.scopes());
        if (!user.roles().contains("admin")) {
            granted.remove("admin");
        }
        if (granted.isEmpty()) {
            throw new RedirectError(auth.redirectUri(), auth.state(), "access_denied", "This account cannot grant any of the requested scopes.");
        }
        return granted;
    }

    private void issueCode(AuthRequest auth, User user, Session session, Set<String> granted, HttpServletResponse response) {
        String code = B64.random(32);
        long now = clock.instant().getEpochSecond();
        stores.saveCode(code, new AuthCode(UUID.randomUUID().toString(), auth.client().clientId(), user.id(), auth.redirectUri(),
                String.join(" ", granted), auth.challenge(), auth.nonce(), session.authTime(), now + properties.codeTtlSeconds(), false));
        stores.audit("code_issued", user.username(), auth.client().clientId(), String.join(" ", granted));
        Map<String, String> result = new LinkedHashMap<>();
        result.put("code", code);
        if (auth.state() != null) {
            result.put("state", auth.state());
        }
        // RFC 9207: naming the issuer lets a client that talks to several servers detect a mix-up.
        result.put("iss", properties.issuer());
        response.setStatus(302);
        response.setHeader("Location", append(auth.redirectUri(), result));
    }

    private AuthRequest validate(MultiValueMap<String, String> input) {
        Map<String, String> parameters = new LinkedHashMap<>();
        for (String name : PARAMETERS) {
            List<String> values = input.get(name);
            if (values == null || values.isEmpty()) {
                continue;
            }
            if (values.size() > 1) {
                throw new PageError("The parameter \"" + name + "\" was sent more than once.");
            }
            if (values.get(0).length() > 2000) {
                throw new PageError("The parameter \"" + name + "\" is too long.");
            }
            parameters.put(name, values.get(0));
        }
        Client client = stores.client(parameters.getOrDefault("client_id", "")).orElseThrow(
                () -> new PageError("The app that sent you here is not registered with this server."));
        String redirectUri = parameters.get("redirect_uri");
        // Exact string match only. Prefix or pattern matching is how redirect addresses get abused.
        if (redirectUri == null || !client.redirectUris().contains(redirectUri)) {
            throw new PageError("The return address in this link is not one the app registered.");
        }
        String state = parameters.get("state");
        if (state != null && state.length() > 512) {
            throw new PageError("The state value is too long.");
        }
        if (!client.grants().contains("authorization_code")) {
            throw new RedirectError(redirectUri, state, "unauthorized_client", "This client may not use the authorization code flow.");
        }
        if (!"code".equals(parameters.get("response_type"))) {
            throw new RedirectError(redirectUri, state, "unsupported_response_type", "Only response_type=code is supported.");
        }
        if (!"S256".equals(parameters.get("code_challenge_method")) || !Pkce.validChallenge(parameters.get("code_challenge"))) {
            throw new RedirectError(redirectUri, state, "invalid_request", "PKCE is required: send code_challenge with code_challenge_method=S256.");
        }
        Set<String> scopes = AccessToken.parseScopes(parameters.get("scope"));
        if (scopes.isEmpty() || !client.scopes().containsAll(scopes)) {
            throw new RedirectError(redirectUri, state, "invalid_scope", "Ask for at least one scope, and only scopes this client is registered for.");
        }
        String nonce = parameters.get("nonce");
        if (nonce != null && nonce.length() > 255) {
            throw new RedirectError(redirectUri, state, "invalid_request", "The nonce is too long.");
        }
        return new AuthRequest(client, redirectUri, scopes, state, parameters.get("code_challenge"), nonce,
                "consent".equals(parameters.get("prompt")), parameters);
    }

    private void loginPage(AuthRequest auth, HttpServletRequest request, HttpServletResponse response, String error, int status) throws IOException {
        List<User> samples = properties.demo() ? stores.sampleUsers() : List.of();
        html(response, status, Pages.login(auth, csrfToken(request, response), error, samples, properties.demoPassword()));
    }

    private Session session(HttpServletRequest request) {
        return stores.session(cookieValue(request, SESSION_COOKIE)).orElse(null);
    }

    /**
     * Double-submit protection for the two forms: the same random value travels in a cookie the
     * browser sends by itself and in a hidden field only this server's own page can fill in.
     */
    private String csrfToken(HttpServletRequest request, HttpServletResponse response) {
        String existing = cookieValue(request, CSRF_COOKIE);
        if (existing != null && existing.length() == 43) {
            return existing;
        }
        String token = B64.random(32);
        cookie(response, CSRF_COOKIE, token, "Strict", 3600);
        return token;
    }

    private static boolean csrfValid(MultiValueMap<String, String> form, HttpServletRequest request) {
        String cookie = cookieValue(request, CSRF_COOKIE);
        return cookie != null && cookie.length() == 43 && B64.constantTimeEquals(cookie, form.getFirst("csrf"));
    }

    private void cookie(HttpServletResponse response, String name, String value, String sameSite, long maxAgeSeconds) {
        response.addHeader("Set-Cookie", ResponseCookie.from(name, value).httpOnly(true).secure(properties.secureCookies())
                .sameSite(sameSite).path("/").maxAge(Duration.ofSeconds(maxAgeSeconds)).build().toString());
    }

    private static String cookieValue(HttpServletRequest request, String name) {
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if (cookie.getName().equals(name)) {
                    return cookie.getValue();
                }
            }
        }
        return null;
    }

    private static String text(MultiValueMap<String, String> form, String name) {
        String value = form.getFirst(name);
        return value == null ? "" : value;
    }

    private void redirectWithError(HttpServletResponse response, RedirectError e) {
        Map<String, String> result = new LinkedHashMap<>();
        result.put("error", e.error);
        result.put("error_description", e.getMessage());
        if (e.state != null) {
            result.put("state", e.state);
        }
        result.put("iss", properties.issuer());
        response.setStatus(302);
        response.setHeader("Location", append(e.redirectUri, result));
    }

    private static String append(String uri, Map<String, String> parameters) {
        return uri + (uri.contains("?") ? "&" : "?") + query(parameters);
    }

    static String query(Map<String, String> parameters) {
        StringBuilder out = new StringBuilder();
        parameters.forEach((name, value) -> {
            if (out.length() > 0) {
                out.append('&');
            }
            out.append(URLEncoder.encode(name, StandardCharsets.UTF_8)).append('=').append(URLEncoder.encode(value, StandardCharsets.UTF_8));
        });
        return out.toString();
    }

    private static void html(HttpServletResponse response, int status, String page) throws IOException {
        response.setStatus(status);
        response.setContentType("text/html;charset=UTF-8");
        response.getWriter().write(page);
    }
}
