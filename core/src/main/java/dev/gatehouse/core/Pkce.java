package dev.gatehouse.core;

import java.util.regex.Pattern;

/**
 * Proof Key for Code Exchange (RFC 7636), S256 only.
 *
 * <p>The client keeps a random verifier and sends only its hash when the sign-in starts.
 * To swap the authorization code for tokens it must present the verifier, so a code that is
 * intercepted on its way back to the client is useless to whoever intercepted it.
 */
public final class Pkce {
    private static final Pattern VERIFIER = Pattern.compile("[A-Za-z0-9\\-._~]{43,128}");
    private static final Pattern CHALLENGE = Pattern.compile("[A-Za-z0-9\\-_]{43}");

    private Pkce() {}

    public static boolean validVerifier(String verifier) {
        return verifier != null && VERIFIER.matcher(verifier).matches();
    }

    public static boolean validChallenge(String challenge) {
        return challenge != null && CHALLENGE.matcher(challenge).matches();
    }

    public static String challenge(String verifier) {
        return B64.sha256(verifier);
    }

    public static boolean matches(String verifier, String challenge) {
        return validVerifier(verifier) && B64.constantTimeEquals(challenge(verifier), challenge);
    }
}
