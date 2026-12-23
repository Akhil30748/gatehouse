package dev.gatehouse.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.gatehouse.auth.AuthorizeController.AuthRequest;
import dev.gatehouse.auth.Models.Client;
import dev.gatehouse.auth.Models.User;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Password hashing and HTML escaping, tested without starting the server. */
class SmallPartsTest {
    private final PasswordHasher hasher = new PasswordHasher(1000);

    @Test
    void theRightPasswordMatchesAndAWrongOneDoesNot() {
        String stored = hasher.hash("correct horse".toCharArray());
        assertTrue(hasher.matches("correct horse".toCharArray(), stored));
        assertFalse(hasher.matches("correct horsf".toCharArray(), stored));
        assertFalse(hasher.matches("".toCharArray(), stored));
    }

    @Test
    void theSamePasswordHashesDifferentlyEveryTime() {
        assertNotEquals(hasher.hash("same".toCharArray()), hasher.hash("same".toCharArray()));
    }

    @Test
    void theStoredTextNeverContainsThePassword() {
        assertFalse(hasher.hash("visible-password".toCharArray()).contains("visible-password"));
    }

    @Test
    void aHashMadeWithAnOlderIterationCountStillVerifies() {
        String old = new PasswordHasher(500).hash("kept".toCharArray());
        assertTrue(old.startsWith("pbkdf2-sha256$500$"));
        assertTrue(new PasswordHasher(2000).matches("kept".toCharArray(), old));
    }

    @Test
    void damagedStoredValuesNeverMatch() {
        for (String stored : List.of("", "plain-text", "pbkdf2-sha256$1000$only-three", "md5$1$a$b", "pbkdf2-sha256$abc$AAAA$AAAA", "pbkdf2-sha256$1000$+++$AAAA")) {
            assertFalse(hasher.matches("x".toCharArray(), stored), stored);
        }
    }

    @Test
    void unicodePasswordsWork() {
        String stored = hasher.hash("పాస్‌వర్డ్ 🔑".toCharArray());
        assertTrue(hasher.matches("పాస్‌వర్డ్ 🔑".toCharArray(), stored));
    }

    @Test
    void escapingNeutralisesEveryCharacterHtmlCares() {
        assertEquals("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", Pages.esc("<script>alert(\"x\")</script>"));
        assertEquals("a &amp; b &#39;c&#39;", Pages.esc("a & b 'c'"));
    }

    /** A client name and a state value are attacker-controlled text that ends up inside the page. */
    @Test
    void hostileTextInAClientNameOrParameterCannotBecomeMarkup() {
        Client client = new Client("x", "<img src=x onerror=alert(1)>", null, Set.of("https://app.example/cb"), Set.of("authorization_code"),
                Set.of("openid"), false, false, 0);
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("state", "\"><script>alert(1)</script>");
        AuthRequest request = new AuthRequest(client, "https://app.example/cb", Set.of("openid"), parameters.get("state"), "c", null, false, parameters);
        User user = new User("id", "u", "<b>Name</b>", "h", Set.of("user"), true);

        String login = Pages.login(request, "csrf", "<i>err</i>", List.of(user), "pw\"");
        String consent = Pages.consent(request, user, Set.of("openid", "<unknown>"), "csrf");
        for (String page : List.of(login, consent, Pages.error("<t>", "<m>"))) {
            assertFalse(page.contains("<script"), "no script element can appear");
            assertFalse(page.contains("<img"), "no injected element can appear");
            assertFalse(page.contains("<i>") || page.contains("<b>Name") || page.contains("<unknown>") || page.contains("<t>"));
        }
        assertTrue(login.contains("value=\"&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""));
    }

    @Test
    void theQueryBuilderEncodesValuesThatWouldBreakOutOfTheUrl() {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("state", "a&b=c\r\nSet-Cookie: x=1");
        parameters.put("scope", "openid profile");
        assertEquals("state=a%26b%3Dc%0D%0ASet-Cookie%3A+x%3D1&scope=openid+profile", AuthorizeController.query(parameters));
    }
}
