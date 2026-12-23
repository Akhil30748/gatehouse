package dev.gatehouse.auth;

import dev.gatehouse.auth.AuthorizeController.AuthRequest;
import dev.gatehouse.auth.Models.User;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The three HTML pages this server shows. They are built by hand, with every value escaped,
 * and contain no script at all, so the pages that handle passwords have nothing to inject into.
 */
final class Pages {
    /** Every scope this server knows, with the sentence shown to the person being asked. */
    static final Map<String, String> SCOPES = scopes();

    private Pages() {}

    private static Map<String, String> scopes() {
        Map<String, String> scopes = new LinkedHashMap<>();
        scopes.put("openid", "Know that it is you who signed in");
        scopes.put("profile", "See your name and username");
        scopes.put("notes:read", "Read your notes");
        scopes.put("notes:write", "Create and delete your notes");
        scopes.put("stats:read", "Read usage statistics");
        scopes.put("admin", "Use administrator functions on your behalf");
        return scopes;
    }

    static String login(AuthRequest auth, String csrf, String error, List<User> samples, String demoPassword) {
        StringBuilder body = new StringBuilder();
        body.append("<p class=\"kicker\">Checkpoint 1 of 2 &middot; Identity</p>");
        body.append("<h1>Sign in</h1>");
        body.append("<p class=\"lead\"><b>").append(esc(auth.client().name())).append("</b> is asking who you are. ")
                .append("Your password is typed here, on the authorization server, and is never shown to the app.</p>");
        if (error != null) {
            body.append("<p class=\"error\" role=\"alert\">").append(esc(error)).append("</p>");
        }
        body.append("<form method=\"post\" action=\"/oauth2/login\" class=\"form\">").append(hidden(auth, csrf));
        body.append("<label for=\"username\">Username</label>");
        body.append("<input id=\"username\" name=\"username\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required maxlength=\"64\" autofocus>");
        body.append("<label for=\"password\">Password</label>");
        body.append("<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required maxlength=\"200\">");
        body.append("<button type=\"submit\" class=\"primary\">Sign in</button></form>");
        if (!samples.isEmpty()) {
            body.append("<div class=\"samples\"><p class=\"kicker\">Demo mode &middot; sample accounts</p>");
            body.append("<p class=\"small\">These accounts exist only so the lab can be tried. One click signs in as that person.</p>");
            for (User user : samples) {
                body.append("<form method=\"post\" action=\"/oauth2/login\">").append(hidden(auth, csrf));
                body.append("<input type=\"hidden\" name=\"username\" value=\"").append(esc(user.username())).append("\">");
                body.append("<input type=\"hidden\" name=\"password\" value=\"").append(esc(demoPassword)).append("\">");
                body.append("<button type=\"submit\" class=\"sample\"><b>").append(esc(user.displayName())).append("</b><span>")
                        .append(esc(user.username())).append(" &middot; ").append(esc(String.join(", ", user.roles()))).append("</span></button></form>");
            }
            body.append("</div>");
        }
        return page("Sign in", body.toString());
    }

    static String consent(AuthRequest auth, User user, Set<String> granted, String csrf) {
        StringBuilder body = new StringBuilder();
        body.append("<p class=\"kicker\">Checkpoint 2 of 2 &middot; Permission</p>");
        body.append("<h1>Allow access?</h1>");
        body.append("<p class=\"lead\">Signed in as <b>").append(esc(user.displayName())).append("</b>. <b>")
                .append(esc(auth.client().name())).append("</b> is asking to:</p><ul class=\"scopes\">");
        for (String scope : granted) {
            body.append("<li><span>").append(esc(SCOPES.getOrDefault(scope, scope))).append("</span><code>").append(esc(scope)).append("</code></li>");
        }
        body.append("</ul>");
        body.append("<p class=\"small\">The app receives a token limited to this list. It does not receive your password, ")
                .append("and it cannot do anything that is not listed.</p>");
        body.append("<form method=\"post\" action=\"/oauth2/consent\" class=\"choice\">").append(hidden(auth, csrf));
        body.append("<button type=\"submit\" name=\"decision\" value=\"approve\" class=\"primary\">Allow</button>");
        body.append("<button type=\"submit\" name=\"decision\" value=\"deny\" class=\"plain\">Deny</button></form>");
        return page("Allow access", body.toString());
    }

    static String error(String title, String message) {
        return page(title, "<p class=\"kicker\">Stopped at the gate</p><h1>" + esc(title) + "</h1><p class=\"lead\">" + esc(message)
                + "</p><p class=\"small\">Nothing was sent to the app. For safety, this server reports the problem here "
                + "and does not redirect to an address it cannot verify.</p>");
    }

    /** The original request travels through each form as hidden fields and is checked again when it comes back. */
    private static String hidden(AuthRequest auth, String csrf) {
        StringBuilder out = new StringBuilder("<input type=\"hidden\" name=\"csrf\" value=\"").append(esc(csrf)).append("\">");
        auth.parameters().forEach((name, value) -> out.append("<input type=\"hidden\" name=\"").append(esc(name))
                .append("\" value=\"").append(esc(value)).append("\">"));
        return out.toString();
    }

    private static String page(String title, String body) {
        return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                + "<meta name=\"robots\" content=\"noindex\"><title>" + esc(title) + " | Gatehouse</title>"
                + "<link rel=\"stylesheet\" href=\"/oauth2/assets/auth.css\"></head><body>"
                + "<header class=\"bar\"><span class=\"mark\">Gatehouse</span><span class=\"tag\">Authorization server</span></header>"
                + "<main class=\"card\">" + body + "</main>"
                + "<footer class=\"foot\">This page is served by the authorization server. It runs no scripts.</footer>"
                + "</body></html>";
    }

    static String esc(String text) {
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }
}
