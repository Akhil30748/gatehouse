package dev.gatehouse.auth;

import dev.gatehouse.auth.Models.AuthCode;
import dev.gatehouse.auth.Models.Client;
import dev.gatehouse.auth.Models.RefreshToken;
import dev.gatehouse.auth.Models.Session;
import dev.gatehouse.auth.Models.User;
import dev.gatehouse.core.AccessToken;
import dev.gatehouse.core.B64;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Repository;

/**
 * All database access for the authorization server.
 *
 * <p>Codes, refresh tokens and session ids are stored only as SHA-256 hashes. They are long
 * random values, so a fast hash is enough, and a leaked database does not hand out working tokens.
 */
@Repository
class Stores {
    private final JdbcClient db;
    private final Clock clock;

    Stores(JdbcClient db, Clock clock) {
        this.db = db;
        this.clock = clock;
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    private static String join(Set<String> values) {
        return String.join(" ", values);
    }

    // ---- users

    Optional<User> userByName(String username) {
        return db.sql("SELECT * FROM users WHERE username = ?").param(username).query(Stores::user).optional();
    }

    Optional<User> userById(String id) {
        return db.sql("SELECT * FROM users WHERE id = ?").param(id).query(Stores::user).optional();
    }

    void createUser(String username, String displayName, String passwordHash, Set<String> roles, boolean sample) {
        db.sql("INSERT INTO users (id, username, display_name, password_hash, roles, sample) VALUES (?, ?, ?, ?, ?, ?)")
                .params(UUID.randomUUID().toString(), username, displayName, passwordHash, join(roles), sample).update();
    }

    List<User> sampleUsers() {
        return db.sql("SELECT * FROM users WHERE sample = TRUE ORDER BY username").query(Stores::user).list();
    }

    private static User user(java.sql.ResultSet row, int n) throws java.sql.SQLException {
        return new User(row.getString("id"), row.getString("username"), row.getString("display_name"),
                row.getString("password_hash"), AccessToken.parseScopes(row.getString("roles")), row.getBoolean("sample"));
    }

    // ---- clients

    Optional<Client> client(String clientId) {
        return db.sql("SELECT * FROM clients WHERE client_id = ?").param(clientId).query((row, n) -> new Client(
                row.getString("client_id"), row.getString("name"), row.getString("secret_hash"),
                AccessToken.parseScopes(row.getString("redirect_uris")), AccessToken.parseScopes(row.getString("grants")),
                AccessToken.parseScopes(row.getString("scopes")), row.getBoolean("dpop_required"),
                row.getBoolean("first_party"), row.getInt("access_ttl"))).optional();
    }

    void saveClient(Client client) {
        db.sql("MERGE INTO clients KEY (client_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .params(client.clientId(), client.name(), client.secretHash(), join(client.redirectUris()), join(client.grants()),
                        join(client.scopes()), client.dpopRequired(), client.firstParty(), client.accessTtl()).update();
    }

    // ---- authorization codes

    void saveCode(String code, AuthCode row) {
        db.sql("INSERT INTO auth_codes (code_hash, family_id, client_id, user_id, redirect_uri, scope, challenge, nonce, auth_time, expires_at)"
                        + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .params(B64.sha256(code), row.familyId(), row.clientId(), row.userId(), row.redirectUri(), row.scope(),
                        row.challenge(), row.nonce(), row.authTime(), row.expiresAt()).update();
    }

    Optional<AuthCode> code(String code) {
        return db.sql("SELECT * FROM auth_codes WHERE code_hash = ?").param(B64.sha256(code)).query((row, n) -> new AuthCode(
                row.getString("family_id"), row.getString("client_id"), row.getString("user_id"), row.getString("redirect_uri"),
                row.getString("scope"), row.getString("challenge"), row.getString("nonce"), row.getLong("auth_time"),
                row.getLong("expires_at"), row.getBoolean("used"))).optional();
    }

    /**
     * Marks a code as used and reports whether this caller was the one who did it. The check and
     * the update are one statement, so two requests racing with the same code cannot both win.
     */
    boolean claimCode(String code) {
        return db.sql("UPDATE auth_codes SET used = TRUE WHERE code_hash = ? AND used = FALSE").param(B64.sha256(code)).update() == 1;
    }

    // ---- refresh tokens

    void saveRefresh(String token, RefreshToken row) {
        db.sql("INSERT INTO refresh_tokens (token_hash, family_id, client_id, user_id, scope, jkt, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .params(B64.sha256(token), row.familyId(), row.clientId(), row.userId(), row.scope(), row.jkt(), row.expiresAt()).update();
    }

    Optional<RefreshToken> refresh(String token) {
        return db.sql("SELECT * FROM refresh_tokens WHERE token_hash = ?").param(B64.sha256(token)).query((row, n) -> new RefreshToken(
                row.getString("family_id"), row.getString("client_id"), row.getString("user_id"), row.getString("scope"),
                row.getString("jkt"), row.getLong("expires_at"), row.getBoolean("used"), row.getBoolean("revoked"))).optional();
    }

    /** Same single-statement claim as for codes: only one request can rotate a given refresh token. */
    boolean claimRefresh(String token) {
        return db.sql("UPDATE refresh_tokens SET used = TRUE WHERE token_hash = ? AND used = FALSE AND revoked = FALSE")
                .param(B64.sha256(token)).update() == 1;
    }

    /** Ends a whole sign-in: every refresh token descended from it, and every access token that carries its id. */
    void revokeGrant(String familyId, long rememberUntil) {
        db.sql("UPDATE refresh_tokens SET revoked = TRUE WHERE family_id = ?").param(familyId).update();
        db.sql("MERGE INTO revoked_grants KEY (family_id) VALUES (?, ?)").params(familyId, rememberUntil).update();
    }

    boolean grantRevoked(String familyId) {
        return familyId != null && db.sql("SELECT COUNT(*) FROM revoked_grants WHERE family_id = ?").param(familyId).query(Integer.class).single() > 0;
    }

    void revokeToken(String tokenId, long expiresAt) {
        db.sql("MERGE INTO revoked_tokens KEY (jti) VALUES (?, ?)").params(tokenId, expiresAt).update();
    }

    boolean tokenRevoked(String tokenId) {
        return db.sql("SELECT COUNT(*) FROM revoked_tokens WHERE jti = ?").param(tokenId).query(Integer.class).single() > 0;
    }

    // ---- consent

    Set<String> consent(String userId, String clientId) {
        return db.sql("SELECT scope FROM consents WHERE user_id = ? AND client_id = ?").params(userId, clientId)
                .query(String.class).optional().map(AccessToken::parseScopes).orElseGet(Set::of);
    }

    void saveConsent(String userId, String clientId, Set<String> scopes) {
        Set<String> all = new java.util.LinkedHashSet<>(consent(userId, clientId));
        all.addAll(scopes);
        db.sql("MERGE INTO consents KEY (user_id, client_id) VALUES (?, ?, ?)").params(userId, clientId, join(all)).update();
    }

    // ---- browser sessions

    String createSession(String userId, long ttlSeconds) {
        String id = B64.random(32);
        db.sql("INSERT INTO sessions (id_hash, user_id, auth_time, expires_at) VALUES (?, ?, ?, ?)")
                .params(B64.sha256(id), userId, now(), now() + ttlSeconds).update();
        return id;
    }

    Optional<Session> session(String id) {
        if (id == null || id.isEmpty() || id.length() > 100) {
            return Optional.empty();
        }
        return db.sql("SELECT user_id, auth_time FROM sessions WHERE id_hash = ? AND expires_at > ?").params(B64.sha256(id), now())
                .query((row, n) -> new Session(row.getString("user_id"), row.getLong("auth_time"))).optional();
    }

    void deleteSession(String id) {
        db.sql("DELETE FROM sessions WHERE id_hash = ?").param(B64.sha256(id)).update();
    }

    // ---- audit

    void audit(String type, String subject, String clientId, String detail) {
        db.sql("INSERT INTO audit (at, type, subject, client_id, detail) VALUES (?, ?, ?, ?, ?)")
                .params(now(), type, subject, clientId, detail == null ? null : detail.substring(0, Math.min(detail.length(), 300))).update();
    }

    List<Map<String, Object>> recentAudit(int limit) {
        return db.sql("SELECT at, type, subject, client_id, detail FROM audit ORDER BY id DESC LIMIT ?").param(limit).query().listOfRows();
    }

    long auditCount(String type) {
        return db.sql("SELECT COUNT(*) FROM audit WHERE type = ?").param(type).query(Long.class).single();
    }

    /** Expired rows are useless, and deleting them keeps the tables small. */
    @Scheduled(fixedDelay = 600_000, initialDelay = 600_000)
    void sweep() {
        long now = now();
        for (String table : List.of("auth_codes", "refresh_tokens", "revoked_grants", "revoked_tokens", "sessions")) {
            db.sql("DELETE FROM " + table + " WHERE expires_at < ?").param(now).update();
        }
    }
}
