package dev.gatehouse.gateway;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.LongAdder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/**
 * A short record of what the gateway decided for each request, and why.
 *
 * <p>It never stores a token, a query string or a body: only the method, the path, the route,
 * the outcome and a shortened subject. The lab page streams it live.
 */
@Component
public class DecisionLog {
    public record Decision(long at, String id, String method, String path, String route, int status,
                           String outcome, String who, boolean reachedService, long millis) {}

    private static final int KEEP = 200;

    private final Deque<Decision> recent = new ArrayDeque<>();
    private final Map<String, LongAdder> counts = new ConcurrentHashMap<>();
    private final List<SseEmitter> listeners = new CopyOnWriteArrayList<>();

    public void record(Decision decision) {
        counts.computeIfAbsent(decision.outcome(), k -> new LongAdder()).increment();
        synchronized (recent) {
            recent.addFirst(decision);
            if (recent.size() > KEEP) {
                recent.removeLast();
            }
        }
        for (SseEmitter listener : listeners) {
            try {
                listener.send(SseEmitter.event().name("decision").data(decision));
            } catch (IOException | IllegalStateException e) {
                listeners.remove(listener);
            }
        }
    }

    public List<Decision> recent(int limit) {
        synchronized (recent) {
            return new ArrayList<>(recent).subList(0, Math.min(limit, recent.size()));
        }
    }

    public Map<String, Long> counts() {
        Map<String, Long> out = new LinkedHashMap<>();
        counts.forEach((outcome, count) -> out.put(outcome, count.sum()));
        return out;
    }

    public SseEmitter subscribe() {
        SseEmitter emitter = new SseEmitter(10 * 60 * 1000L);
        if (listeners.size() >= 50) {
            emitter.complete();
            return emitter;
        }
        listeners.add(emitter);
        emitter.onCompletion(() -> listeners.remove(emitter));
        emitter.onTimeout(emitter::complete);
        emitter.onError(e -> listeners.remove(emitter));
        return emitter;
    }
}
