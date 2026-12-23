package dev.gatehouse.core;

/**
 * A token or proof was rejected. The code is a stable machine-readable reason, such as
 * "bad_signature" or "expired"; the message is for a person reading a log or a lab screen.
 */
public class TokenException extends RuntimeException {
    private final String code;

    public TokenException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
