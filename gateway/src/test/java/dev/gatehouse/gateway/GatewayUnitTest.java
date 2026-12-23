package dev.gatehouse.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.gatehouse.gateway.CircuitBreaker.State;
import dev.gatehouse.gateway.GatewayProperties.Route;
import dev.gatehouse.gateway.RouteTable.Kind;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/** The gateway's three mechanisms, each tested alone with a clock the test controls. */
class GatewayUnitTest {
    static final class ManualClock extends Clock {
        long millis = 1_000_000;

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(millis); }
        @Override public long millis() { return millis; }
    }

    @Nested
    class RateLimiting {
        private final AtomicLong nanos = new AtomicLong(1);
        private final RateLimiter limiter = new RateLimiter(nanos::get);

        private void advanceMillis(long ms) {
            nanos.addAndGet(ms * 1_000_000);
        }

        @Test
        void aBurstIsAllowedUpToTheBucketSize() {
            for (int i = 0; i < 5; i++) {
                assertTrue(limiter.tryAcquire("a", 5, 1).allowed());
            }
            assertFalse(limiter.tryAcquire("a", 5, 1).allowed());
        }

        @Test
        void tokensComeBackAtTheConfiguredRate() {
            for (int i = 0; i < 5; i++) {
                limiter.tryAcquire("a", 5, 2);
            }
            advanceMillis(400);
            assertFalse(limiter.tryAcquire("a", 5, 2).allowed(), "0.8 of a token is not a token");
            advanceMillis(150);
            assertTrue(limiter.tryAcquire("a", 5, 2).allowed());
            assertFalse(limiter.tryAcquire("a", 5, 2).allowed());
        }

        @Test
        void aLongQuietPeriodNeverGivesMoreThanOneBurst() {
            limiter.tryAcquire("a", 3, 10);
            advanceMillis(3_600_000);
            int allowed = 0;
            for (int i = 0; i < 20; i++) {
                if (limiter.tryAcquire("a", 3, 10).allowed()) {
                    allowed++;
                }
            }
            assertEquals(3, allowed);
        }

        @Test
        void oneCallerRunningOutDoesNotAffectAnother() {
            for (int i = 0; i < 10; i++) {
                limiter.tryAcquire("flooder", 2, 1);
            }
            assertFalse(limiter.tryAcquire("flooder", 2, 1).allowed());
            assertTrue(limiter.tryAcquire("someone-else", 2, 1).allowed());
        }

        @Test
        void aRefusalSaysHowLongToWait() {
            limiter.tryAcquire("a", 1, 0.5);
            RateLimiter.Decision refused = limiter.tryAcquire("a", 1, 0.5);
            assertFalse(refused.allowed());
            assertEquals(2, refused.retryAfterSeconds());
        }

        @Test
        void aClockThatStepsBackwardsDoesNotMintTokens() {
            limiter.tryAcquire("a", 1, 100);
            nanos.addAndGet(-5_000_000_000L);
            assertFalse(limiter.tryAcquire("a", 1, 100).allowed());
        }

        @Test
        void simultaneousCallersNeverGetMoreThanTheBurst() throws Exception {
            AtomicInteger allowed = new AtomicInteger();
            CountDownLatch start = new CountDownLatch(1);
            try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
                for (int i = 0; i < 400; i++) {
                    pool.submit(() -> {
                        start.await();
                        if (limiter.tryAcquire("shared", 50, 0.001).allowed()) {
                            allowed.incrementAndGet();
                        }
                        return null;
                    });
                }
                start.countDown();
            }
            assertEquals(50, allowed.get());
        }
    }

    @Nested
    class CircuitBreaking {
        private final ManualClock clock = new ManualClock();
        private final CircuitBreaker breaker = new CircuitBreaker(clock, 3, 5000);

        private void fail(int times) {
            for (int i = 0; i < times; i++) {
                assertTrue(breaker.allow());
                breaker.record(false);
            }
        }

        @Test
        void itStaysClosedWhileFailuresAreBelowTheThreshold() {
            fail(2);
            assertEquals(State.CLOSED, breaker.state());
            assertTrue(breaker.allow());
        }

        @Test
        void aSuccessResetsTheCount() {
            fail(2);
            breaker.allow();
            breaker.record(true);
            fail(2);
            assertEquals(State.CLOSED, breaker.state());
        }

        @Test
        void itOpensAfterARunOfFailuresAndRefusesAtOnce() {
            fail(3);
            assertEquals(State.OPEN, breaker.state());
            assertFalse(breaker.allow());
            assertEquals(5, breaker.retryAfterSeconds());
            clock.millis += 4999;
            assertFalse(breaker.allow());
        }

        @Test
        void afterThePauseExactlyOneTrialIsLetThrough() {
            fail(3);
            clock.millis += 5000;
            assertEquals(State.HALF_OPEN, breaker.state());
            assertTrue(breaker.allow());
            assertFalse(breaker.allow(), "a second request must wait for the trial's result");
            assertFalse(breaker.allow());
        }

        @Test
        void aSuccessfulTrialClosesTheCircuit() {
            fail(3);
            clock.millis += 5000;
            breaker.allow();
            breaker.record(true);
            assertEquals(State.CLOSED, breaker.state());
            assertTrue(breaker.allow());
            assertTrue(breaker.allow());
        }

        @Test
        void aFailedTrialOpensItAgainForAFullPause() {
            fail(3);
            clock.millis += 5000;
            breaker.allow();
            breaker.record(false);
            assertEquals(State.OPEN, breaker.state());
            clock.millis += 4999;
            assertFalse(breaker.allow());
            clock.millis += 1;
            assertTrue(breaker.allow());
        }

        @Test
        void aLateAnswerFromBeforeTheCircuitOpenedChangesNothing() {
            fail(3);
            breaker.record(true);
            assertEquals(State.OPEN, breaker.state());
            assertFalse(breaker.allow());
        }

        @Test
        void manyThreadsAtTheEndOfThePauseStillProduceOneTrial() throws Exception {
            fail(3);
            clock.millis += 5000;
            AtomicInteger trials = new AtomicInteger();
            CountDownLatch start = new CountDownLatch(1);
            try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
                for (int i = 0; i < 200; i++) {
                    pool.submit(() -> {
                        start.await();
                        if (breaker.allow()) {
                            trials.incrementAndGet();
                        }
                        return null;
                    });
                }
                start.countDown();
            }
            assertEquals(1, trials.get());
        }
    }

    @Nested
    class Routing {
        private Route route(String id, String path, List<String> methods, String access) {
            return new Route(id, path, methods, "http://upstream", access, List.of(), List.of(), false, 10, 1);
        }

        private final RouteTable table = new RouteTable(List.of(
                route("read", "/api/notes/**", List.of("GET"), "token"),
                route("write", "/api/notes/**", List.of("POST", "DELETE"), "token"),
                route("exact", "/api/unstable", List.of("GET"), "token"),
                route("auth", "/oauth2/**", List.of(), "public")));

        @Test
        void theFirstRuleThatMatchesPathAndMethodWins() {
            assertEquals("read", table.match("GET", "/api/notes").route().id());
            assertEquals("read", table.match("GET", "/api/notes/abc").route().id());
            assertEquals("write", table.match("DELETE", "/api/notes/abc").route().id());
            assertEquals("auth", table.match("PATCH", "/oauth2/token").route().id());
        }

        @Test
        void aKnownPathWithAnotherMethodIsNotTheSameAsAnUnknownPath() {
            assertEquals(Kind.METHOD_NOT_ALLOWED, table.match("PUT", "/api/notes").kind());
            assertEquals(Kind.NO_ROUTE, table.match("GET", "/api/other").kind());
            assertEquals(Kind.NO_ROUTE, table.match("GET", "/index.html").kind());
        }

        @Test
        void anExactPathDoesNotCoverLongerPaths() {
            assertEquals(Kind.MATCHED, table.match("GET", "/api/unstable").kind());
            assertEquals(Kind.NO_ROUTE, table.match("GET", "/api/unstable/extra").kind());
            assertEquals(Kind.NO_ROUTE, table.match("GET", "/api/notesX").kind());
        }

        @Test
        void matchingIsCaseSensitive() {
            assertEquals(Kind.NO_ROUTE, table.match("GET", "/API/notes").kind());
        }

        @Test
        void pathsTwoServersCouldReadDifferentlyAreRefused() {
            for (String path : List.of("/api/notes/../admin", "/api/notes/./x", "/api//notes", "/api/notes/%2e%2e/admin",
                    "/api/notes/%2E%2E/admin", "/api/notes%2fadmin", "/api/notes/..%2Fadmin", "/api/notes;jsessionid=1",
                    "/api/notes\\admin", "/api/notes/%5cadmin", "/api/notes/%00", "/api/notes/%252e%252e", "/api/notes/a b",
                    "/api/notes/\u00e9", "api/notes", "")) {
                assertEquals(Kind.BAD_PATH, table.match("GET", path).kind(), path);
            }
            assertEquals(Kind.BAD_PATH, table.match("GET", null).kind());
            assertEquals(Kind.BAD_PATH, table.match("GET", "/" + "a".repeat(3000)).kind());
        }

        @Test
        void ordinaryPathsAreNotRefused() {
            for (String path : List.of("/api/notes", "/api/notes/5f1c-a", "/api/notes/hello%20world", "/api/notes/a.b", "/api/notes/..a")) {
                assertEquals(Kind.MATCHED, table.match("GET", path).kind(), path);
            }
        }

        @Test
        void aRuleWithAMistakeStopsTheGatewayFromStarting() {
            assertThrows(IllegalArgumentException.class, () -> new RouteTable(List.of(route("x", "/a", List.of(), "open-ish"))));
            assertThrows(IllegalArgumentException.class, () -> new RouteTable(List.of(new Route("x", "/a", null, null, "token", null, null, false, 1, 1))));
        }

        @Test
        void aRuleWithNoListsMeansNoExtraRequirements() {
            Route route = new Route("x", "/a", null, "http://u", "token", null, null, false, 1, 1);
            assertTrue(route.methods().isEmpty() && route.scopes().isEmpty() && route.roles().isEmpty());
            assertFalse(route.open());
        }
    }
}
