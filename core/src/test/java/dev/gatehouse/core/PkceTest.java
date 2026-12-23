package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PkceTest {
    /** The verifier and challenge from Appendix B of RFC 7636. */
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void challengeMatchesThePublishedExample() {
        assertEquals(CHALLENGE, Pkce.challenge(VERIFIER));
        assertTrue(Pkce.matches(VERIFIER, CHALLENGE));
    }

    @Test
    void aDifferentVerifierDoesNotMatch() {
        assertFalse(Pkce.matches(VERIFIER.replace('d', 'e'), CHALLENGE));
    }

    @Test
    void theChallengeItselfIsNotAccepted() {
        assertFalse(Pkce.matches(CHALLENGE, CHALLENGE));
    }

    @Test
    void verifierLengthLimitsAreEnforced() {
        assertFalse(Pkce.validVerifier("a".repeat(42)));
        assertTrue(Pkce.validVerifier("a".repeat(43)));
        assertTrue(Pkce.validVerifier("a".repeat(128)));
        assertFalse(Pkce.validVerifier("a".repeat(129)));
        assertFalse(Pkce.validVerifier(null));
    }

    @Test
    void verifierCharacterSetIsEnforced() {
        assertTrue(Pkce.validVerifier("A-Z_a.z~0-9".repeat(4)));
        assertFalse(Pkce.validVerifier("a".repeat(42) + " "));
        assertFalse(Pkce.validVerifier("a".repeat(42) + "+"));
        assertFalse(Pkce.validVerifier("a".repeat(42) + "\n"));
    }

    @Test
    void challengeFormatIsEnforced() {
        assertTrue(Pkce.validChallenge(CHALLENGE));
        assertFalse(Pkce.validChallenge(CHALLENGE + "A"));
        assertFalse(Pkce.validChallenge("plain"));
        assertFalse(Pkce.validChallenge(null));
    }
}
