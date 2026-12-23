package dev.gatehouse.core;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

/** A clock the tests can move by hand, so nothing waits for real time. */
public final class TestClock extends Clock {
    private volatile long millis;

    public TestClock(long epochSeconds) {
        this.millis = epochSeconds * 1000;
    }

    public void advanceSeconds(long seconds) {
        millis += seconds * 1000;
    }

    public void advanceMillis(long ms) {
        millis += ms;
    }

    public long seconds() {
        return millis / 1000;
    }

    @Override public ZoneId getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(ZoneId zone) { return this; }
    @Override public Instant instant() { return Instant.ofEpochMilli(millis); }
    @Override public long millis() { return millis; }
}
