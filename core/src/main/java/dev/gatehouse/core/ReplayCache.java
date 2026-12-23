package dev.gatehouse.core;

import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Remembers one-time values until they expire, so the same value cannot be used twice.
 *
 * <p>The cache has a hard size limit. When it is full it refuses new values instead of
 * forgetting old ones, because forgetting would silently re-open the replay window.
 */
public final class ReplayCache {
    private final ConcurrentHashMap<String, Long> seen = new ConcurrentHashMap<>();
    private final AtomicLong lastSweep = new AtomicLong();
    private final Clock clock;
    private final int capacity;

    public ReplayCache(Clock clock, int capacity) {
        this.clock = clock;
        this.capacity = capacity;
    }

    /** Returns true the first time a value is seen, false on every replay before it expires. */
    public boolean firstUse(String value, long expiresAtMillis) {
        long now = clock.millis();
        sweep(now);
        if (seen.size() >= capacity) {
            throw new TokenException("busy", "Too many proofs are being checked. Try again shortly.");
        }
        Long previous = seen.putIfAbsent(value, expiresAtMillis);
        if (previous == null) {
            return true;
        }
        // An expired entry that has not been swept yet does not count as a replay.
        return previous <= now && seen.replace(value, previous, expiresAtMillis);
    }

    public int size() {
        return seen.size();
    }

    private void sweep(long now) {
        long last = lastSweep.get();
        boolean due = now - last >= 1000 || seen.size() >= capacity;
        if (due && lastSweep.compareAndSet(last, now)) {
            seen.values().removeIf(expiry -> expiry <= now);
        }
    }
}
