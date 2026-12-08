package com.dnsense.cache;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

public class CacheManager implements AutoCloseable {
    private final DNSCache cache;
    private final ConcurrentHashMap<String, CompletableFuture<CacheEntry>> inFlightQueries = new ConcurrentHashMap<>();
    private final ScheduledExecutorService cleanupScheduler;

    public CacheManager(DNSCache cache, int cleanupIntervalSeconds) {
        this.cache = cache;
        this.cleanupScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "dnsense-cache-cleaner");
            t.setDaemon(true);
            return t;
        });
        this.cleanupScheduler.scheduleAtFixedRate(
                cache::purgeExpired,
                cleanupIntervalSeconds,
                cleanupIntervalSeconds,
                TimeUnit.SECONDS
        );
    }

    public CacheEntry lookup(String key) {
        return cache.get(key);
    }

    public CacheEntry resolveSingleFlight(String key, Supplier<CacheEntry> upstreamLoader) throws Exception {
        CompletableFuture<CacheEntry> newFuture = new CompletableFuture<>();
        CompletableFuture<CacheEntry> existing = inFlightQueries.putIfAbsent(key, newFuture);
        if (existing != null) {
            return existing.get();
        }
        try {
            CacheEntry result = upstreamLoader.get();
            if (result != null) {
                cache.put(result);
            }
            newFuture.complete(result);
            return result;
        } catch (Throwable t) {
            newFuture.completeExceptionally(t);
            if (t instanceof Exception e) throw e;
            throw new RuntimeException(t);
        } finally {
            inFlightQueries.remove(key, newFuture);
        }
    }

    public DNSCache getCache() {
        return cache;
    }

    @Override
    public void close() {
        cleanupScheduler.shutdownNow();
    }
}
