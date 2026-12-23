package dev.gatehouse.gateway;

import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * A token bucket for each caller.
 *
 * <p>Each bucket holds up to {@code burst} tokens and refills at {@code perSecond}. A request
 * takes one token; an empty bucket means 429. This allows short bursts, which real clients
 * produce, while holding the long-run rate to the limit.
 */
public final class RateLimiter {
    public record Decision(boolean allowed, long retryAfterSeconds) {}

    private static final class Bucket {
        double tokens;
        long lastNanos;

        Bucket(double tokens, long now) {
            this.tokens = tokens;
            this.lastNanos = now;
        }
    }

    private static final int MAX_BUCKETS = 100_000;

    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final LongSupplier nanoTime;

    public RateLimiter(LongSupplier nanoTime) {
        this.nanoTime = nanoTime;
    }

    public Decision tryAcquire(String key, int burst, double perSecond) {
        long now = nanoTime.getAsLong();
        if (buckets.size() >= MAX_BUCKETS) {
            evictIdle(now);
        }
        Bucket bucket = buckets.computeIfAbsent(key, k -> new Bucket(burst, now));
        synchronized (bucket) {
            double refill = (now - bucket.lastNanos) / 1e9 * perSecond;
            bucket.tokens = Math.min(burst, bucket.tokens + Math.max(0, refill));
            bucket.lastNanos = now;
            if (bucket.tokens >= 1) {
                bucket.tokens -= 1;
                return new Decision(true, 0);
            }
            return new Decision(false, (long) Math.ceil((1 - bucket.tokens) / perSecond));
        }
    }

    public int trackedCallers() {
        return buckets.size();
    }

    /** A bucket untouched for a minute is full again, so dropping it loses nothing. */
    private void evictIdle(long now) {
        buckets.values().removeIf(bucket -> now - bucket.lastNanos > 60_000_000_000L);
    }
}
