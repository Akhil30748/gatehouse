package dev.gatehouse.gateway;

import java.time.Clock;

/**
 * Stops sending requests to a service that keeps failing.
 *
 * <p>CLOSED: requests flow. After a run of failures it becomes OPEN: requests are refused at once,
 * which spares the struggling service and gives callers a fast answer instead of a slow timeout.
 * After a pause it becomes HALF_OPEN and lets exactly one request through as a trial. If the trial
 * succeeds the circuit closes; if it fails the circuit opens again.
 */
public final class CircuitBreaker {
    public enum State { CLOSED, OPEN, HALF_OPEN }

    private final Clock clock;
    private final int failureThreshold;
    private final long openMillis;

    private State state = State.CLOSED;
    private int consecutiveFailures;
    private long openedAt;
    private boolean trialInFlight;

    public CircuitBreaker(Clock clock, int failureThreshold, long openMillis) {
        this.clock = clock;
        this.failureThreshold = failureThreshold;
        this.openMillis = openMillis;
    }

    /** Asks whether a request may be sent now. A caller that gets true must report the result. */
    public synchronized boolean allow() {
        switch (state) {
            case CLOSED:
                return true;
            case OPEN:
                if (clock.millis() - openedAt < openMillis) {
                    return false;
                }
                state = State.HALF_OPEN;
                trialInFlight = true;
                return true;
            default:
                if (trialInFlight) {
                    return false;
                }
                trialInFlight = true;
                return true;
        }
    }

    public synchronized void record(boolean success) {
        switch (state) {
            case HALF_OPEN:
                trialInFlight = false;
                if (success) {
                    state = State.CLOSED;
                    consecutiveFailures = 0;
                } else {
                    open();
                }
                break;
            case CLOSED:
                if (success) {
                    consecutiveFailures = 0;
                } else if (++consecutiveFailures >= failureThreshold) {
                    open();
                }
                break;
            default:
                // A late answer to a request sent before the circuit opened changes nothing.
        }
    }

    public synchronized State state() {
        if (state == State.OPEN && clock.millis() - openedAt >= openMillis) {
            return State.HALF_OPEN;
        }
        return state;
    }

    public synchronized long retryAfterSeconds() {
        return state == State.OPEN ? Math.max(1, (openMillis - (clock.millis() - openedAt) + 999) / 1000) : 1;
    }

    private void open() {
        state = State.OPEN;
        openedAt = clock.millis();
        consecutiveFailures = 0;
        trialInFlight = false;
    }
}
