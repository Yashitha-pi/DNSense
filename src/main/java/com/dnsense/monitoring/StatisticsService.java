package com.dnsense.monitoring;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

public class StatisticsService {
    private final LongAdder totalRequests = new LongAdder();
    private final LongAdder successfulRequests = new LongAdder();
    private final LongAdder blockedRequests = new LongAdder();
    private final LongAdder failedRequests = new LongAdder();
    private final LongAdder cacheHits = new LongAdder();
    private final LongAdder cacheMisses = new LongAdder();
    private final LongAdder totalLatencyMs = new LongAdder();
    private final AtomicLong activeConnections = new AtomicLong(0);

    public void recordRequest(String status, String cacheStatus, long latencyMs) {
        totalRequests.increment();
        totalLatencyMs.add(Math.max(0, latencyMs));

        if ("SUCCESS".equalsIgnoreCase(status)) {
            successfulRequests.increment();
        } else if ("BLOCKED".equalsIgnoreCase(status)) {
            blockedRequests.increment();
        } else {
            failedRequests.increment();
        }

        if ("HIT".equalsIgnoreCase(cacheStatus)) {
            cacheHits.increment();
        } else if ("MISS".equalsIgnoreCase(cacheStatus)) {
            cacheMisses.increment();
        }
    }

    public void incrementConnections() { activeConnections.incrementAndGet(); }
    public void decrementConnections() { activeConnections.decrementAndGet(); }

    public Map<String, Object> snapshot(int cacheSize, int maxCacheSize, boolean cacheEnabled, boolean filteringEnabled) {
        long total = totalRequests.sum();
        long hits = cacheHits.sum();
        long misses = cacheMisses.sum();
        long evaluated = hits + misses;
        double hitRate = evaluated > 0 ? (hits * 100.0) / evaluated : 0.0;
        double avgLatency = total > 0 ? (totalLatencyMs.sum() * 1.0) / total : 0.0;

        Runtime rt = Runtime.getRuntime();
        long usedMemMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long maxMemMb = rt.maxMemory() / (1024 * 1024);

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalRequests", total);
        stats.put("successfulRequests", successfulRequests.sum());
        stats.put("blockedRequests", blockedRequests.sum());
        stats.put("failedRequests", failedRequests.sum());
        stats.put("cacheHits", hits);
        stats.put("cacheMisses", misses);
        stats.put("cacheHitRate", Math.round(hitRate * 10.0) / 10.0);
        stats.put("avgResponseTimeMs", Math.round(avgLatency * 10.0) / 10.0);
        stats.put("activeConnections", activeConnections.get());
        stats.put("cacheEntries", cacheSize);
        stats.put("cacheMaxEntries", maxCacheSize);
        stats.put("cacheEnabled", cacheEnabled);
        stats.put("filteringEnabled", filteringEnabled);
        stats.put("usedMemoryMb", usedMemMb);
        stats.put("maxMemoryMb", maxMemMb);
        return stats;
    }
}
