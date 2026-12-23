package dev.gatehouse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class ReplayCacheTest {
    private final TestClock clock = new TestClock(1_000_000);

    @Test
    void secondUseIsAReplay() {
        ReplayCache cache = new ReplayCache(clock, 100);
        assertTrue(cache.firstUse("a", clock.millis() + 5000));
        assertFalse(cache.firstUse("a", clock.millis() + 5000));
        assertTrue(cache.firstUse("b", clock.millis() + 5000));
    }

    @Test
    void valueCanBeUsedAgainOnlyAfterItExpires() {
        ReplayCache cache = new ReplayCache(clock, 100);
        assertTrue(cache.firstUse("a", clock.millis() + 5000));
        clock.advanceMillis(4999);
        assertFalse(cache.firstUse("a", clock.millis() + 5000));
        clock.advanceMillis(2);
        assertTrue(cache.firstUse("a", clock.millis() + 5000));
    }

    @Test
    void expiredValuesAreSweptOut() {
        ReplayCache cache = new ReplayCache(clock, 100);
        for (int i = 0; i < 50; i++) {
            cache.firstUse("v" + i, clock.millis() + 1000);
        }
        clock.advanceSeconds(5);
        cache.firstUse("fresh", clock.millis() + 1000);
        assertEquals(1, cache.size());
    }

    @Test
    void aFullCacheRefusesInsteadOfForgetting() {
        ReplayCache cache = new ReplayCache(clock, 10);
        for (int i = 0; i < 10; i++) {
            assertTrue(cache.firstUse("v" + i, clock.millis() + 60_000));
        }
        assertEquals("busy", assertThrows(TokenException.class, () -> cache.firstUse("one-more", clock.millis() + 60_000)).code());
        clock.advanceSeconds(61);
        assertTrue(cache.firstUse("one-more", clock.millis() + 60_000));
    }

    @Test
    void onlyOneOfManySimultaneousUsesWins() throws Exception {
        ReplayCache cache = new ReplayCache(clock, 1000);
        AtomicInteger winners = new AtomicInteger();
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
            for (int i = 0; i < 64; i++) {
                pool.submit(() -> {
                    start.await();
                    if (cache.firstUse("same", clock.millis() + 60_000)) {
                        winners.incrementAndGet();
                    }
                    return null;
                });
            }
            start.countDown();
        }
        assertEquals(1, winners.get());
    }
}
