package com.dnsense.monitoring;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

public class EventPublisher {
    private static final int MAX_RETAINED_REQUESTS = 200;
    private final List<Consumer<ProcessingEvent>> subscribers = new CopyOnWriteArrayList<>();

    private final Map<String, List<ProcessingEvent>> recentTraces = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, List<ProcessingEvent>> eldest) {
                    return size() > MAX_RETAINED_REQUESTS;
                }
            }
    );

    public void subscribe(Consumer<ProcessingEvent> listener) {
        subscribers.add(listener);
    }

    public void unsubscribe(Consumer<ProcessingEvent> listener) {
        subscribers.remove(listener);
    }

    public void publish(ProcessingEvent event) {
        recentTraces.computeIfAbsent(event.getRequestId(), k -> new CopyOnWriteArrayList<>()).add(event);
        for (Consumer<ProcessingEvent> subscriber : subscribers) {
            try {
                subscriber.accept(event);
            } catch (Exception ignored) {}
        }
    }

    public List<ProcessingEvent> getEventsForRequest(String requestId) {
        List<ProcessingEvent> events = recentTraces.get(requestId);
        return events != null ? List.copyOf(events) : List.of();
    }
}
