package dev.gatehouse.auth;

import dev.gatehouse.core.EcKeys;
import dev.gatehouse.core.Json;
import dev.gatehouse.core.TokenVerifier;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * The server's signing keys.
 *
 * <p>One key signs at a time, and the key that will sign next is already published as a standby.
 * Rotating retires the signing key, promotes the standby and creates a new standby. Because the
 * new signing key was published before it signed anything, an API that cached the key list
 * earlier already knows it. The retired public key stays published until every token it signed
 * has expired. So rotation breaks neither old tokens nor new ones.
 * A key's id is its RFC 7638 thumbprint, so the id cannot be reused for a different key.
 *
 * <p>Private keys are kept in the database here. A production deployment should keep them in
 * a key management service or hardware module instead; see DESIGN.md.
 */
@Service
public class KeyService implements TokenVerifier.KeyLookup {
    public record SigningKey(String keyId, PrivateKey privateKey) {}

    private record Snapshot(SigningKey active, Map<String, PublicKey> verification, List<Map<String, Object>> published) {}

    private final JdbcClient db;
    private final Clock clock;
    private final long keepRetiredSeconds;
    private volatile Snapshot snapshot;

    KeyService(JdbcClient db, Clock clock, AuthProperties properties) {
        this.db = db;
        this.clock = clock;
        // Long enough for the longest-lived token signed by a retired key to expire, plus a margin.
        this.keepRetiredSeconds = properties.accessTtlSeconds() + 3600L;
        if (count("activated_at IS NOT NULL AND retired_at IS NULL") == 0) {
            if (count("activated_at IS NULL AND retired_at IS NULL") == 0) {
                create();
            }
            promoteStandby();
        }
        if (count("activated_at IS NULL AND retired_at IS NULL") == 0) {
            create();
        }
        reload();
    }

    public SigningKey active() {
        return snapshot.active();
    }

    /** The public keys in the form the JWKS endpoint serves. */
    public List<Map<String, Object>> published() {
        return snapshot.published();
    }

    @Override
    public PublicKey find(String keyId) {
        return snapshot.verification().get(keyId);
    }

    public synchronized String rotate() {
        db.sql("UPDATE signing_keys SET retired_at = ? WHERE activated_at IS NOT NULL AND retired_at IS NULL")
                .param(clock.instant().getEpochSecond()).update();
        promoteStandby();
        create();
        reload();
        return snapshot.active().keyId();
    }

    private int count(String condition) {
        return db.sql("SELECT COUNT(*) FROM signing_keys WHERE " + condition).query(Integer.class).single();
    }

    private void promoteStandby() {
        db.sql("UPDATE signing_keys SET activated_at = ? WHERE activated_at IS NULL AND retired_at IS NULL")
                .param(clock.instant().getEpochSecond()).update();
    }

    private String create() {
        KeyPair pair = EcKeys.generate();
        Map<String, Object> jwk = EcKeys.toJwk((ECPublicKey) pair.getPublic());
        String keyId = EcKeys.thumbprint(jwk);
        db.sql("INSERT INTO signing_keys (kid, private_key, public_jwk, created_at) VALUES (?, ?, ?, ?)")
                .params(keyId, pair.getPrivate().getEncoded(), new String(Json.write(jwk), StandardCharsets.UTF_8),
                        clock.instant().getEpochSecond()).update();
        return keyId;
    }

    private synchronized void reload() {
        long cutoff = clock.instant().getEpochSecond() - keepRetiredSeconds;
        Map<String, PublicKey> verification = new LinkedHashMap<>();
        List<Map<String, Object>> published = new ArrayList<>();
        SigningKey[] active = new SigningKey[1];
        db.sql("SELECT kid, private_key, public_jwk, activated_at, retired_at FROM signing_keys WHERE retired_at IS NULL OR retired_at > ? ORDER BY created_at DESC")
                .param(cutoff).query(row -> {
                    String keyId = row.getString("kid");
                    Map<String, Object> jwk = new LinkedHashMap<>(Json.parseObject(row.getString("public_jwk").getBytes(StandardCharsets.UTF_8)));
                    verification.put(keyId, EcKeys.fromJwk(jwk));
                    jwk.put("kid", keyId);
                    jwk.put("use", "sig");
                    jwk.put("alg", "ES256");
                    published.add(jwk);
                    if (row.getObject("retired_at") == null && row.getObject("activated_at") != null) {
                        active[0] = new SigningKey(keyId, EcKeys.privateKey(row.getBytes("private_key")));
                    }
                });
        snapshot = new Snapshot(active[0], Map.copyOf(verification), List.copyOf(published));
    }
}
