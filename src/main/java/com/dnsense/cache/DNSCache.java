package com.dnsense.cache;

import com.dnsense.protocol.DnsRecordInfo;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;

public class DNSCache {
    private final AtomicInteger maxEntries;
    private final AtomicBoolean enabled = new AtomicBoolean(true);
    private final LongAdder hits = new LongAdder();
    private final LongAdder misses = new LongAdder();
    private final LongAdder evictions = new LongAdder();

    private final Map<String, CacheEntry> lruMap;

    public DNSCache(int initialMaxEntries) {
        this.maxEntries = new AtomicInteger(Math.max(16, initialMaxEntries));
        this.lruMap = Collections.synchronizedMap(new LinkedHashMap<>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
                boolean shouldEvict = size() > maxEntries.get();
                if (shouldEvict) {
                    evictions.increment();
                }
                return shouldEvict;
            }
        });
    }

    public static String buildKey(String normalizedDomain, String recordType, String upstreamHost) {
        return normalizedDomain + "|" + recordType.toUpperCase() + "|IN|" + upstreamHost;
    }

    public CacheEntry get(String key) {
        if (!enabled.get()) {
            misses.increment();
            return null;
        }
        synchronized (lruMap) {
            CacheEntry entry = lruMap.get(key);
            if (entry == null) {
                misses.increment();
                return null;
            }
            if (entry.isExpired()) {
                lruMap.remove(key);
                misses.increment();
                return null;
            }
            hits.increment();
            return entry;
        }
    }

    public void put(CacheEntry entry) {
        if (!enabled.get() || entry == null || entry.getOriginalTtlSeconds() <= 0) {
            return;
        }
        synchronized (lruMap) {
            lruMap.put(entry.getCacheKey(), entry);
        }
    }

    public int purgeExpired() {
        int removed = 0;
        synchronized (lruMap) {
            Iterator<Map.Entry<String, CacheEntry>> it = lruMap.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue().isExpired()) {
                    it.remove();
                    removed++;
                }
            }
        }
        return removed;
    }

    public void clear() {
        synchronized (lruMap) {
            lruMap.clear();
        }
    }

    public boolean removeByDomain(String normalizedDomain) {
        boolean removedAny = false;
        synchronized (lruMap) {
            Iterator<Map.Entry<String, CacheEntry>> it = lruMap.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue().getDomain().equalsIgnoreCase(normalizedDomain)) {
                    it.remove();
                    removedAny = true;
                }
            }
        }
        return removedAny;
    }

    public List<Map<String, Object>> snapshotEntries() {
        purgeExpired();
        List<Map<String, Object>> list = new ArrayList<>();
        synchronized (lruMap) {
            for (CacheEntry entry : lruMap.values()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("cacheKey", entry.getCacheKey());
                m.put("domain", entry.getDomain());
                m.put("recordType", entry.getRecordType());
                m.put("records", entry.getRecords().stream().map(DnsRecordInfo::getAddress).toList());
                m.put("originalTtl", entry.getOriginalTtlSeconds());
                m.put("remainingTtl", entry.getRemainingTtlSeconds());
                m.put("insertedAt", entry.getInsertedAtWallClock().toString());
                m.put("expiresAt", entry.getExpiresAtWallClock().toString());
                m.put("negative", entry.isNegativeEntry());
                list.add(m);
            }
        }
        return list;
    }

    public int size() { return lruMap.size(); }
    public int getMaxEntries() { return maxEntries.get(); }
    public void setMaxEntries(int newMax) {
        int bounded = Math.max(16, Math.min(newMax, 50000));
        maxEntries.set(bounded);
        synchronized (lruMap) {
            while (lruMap.size() > bounded) {
                Iterator<String> it = lruMap.keySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                    evictions.increment();
                }
            }
        }
    }
    public boolean isEnabled() { return enabled.get(); }
    public void setEnabled(boolean value) { enabled.set(value); }
    public long getHits() { return hits.sum(); }
    public long getMisses() { return misses.sum(); }
    public long getEvictions() { return evictions.sum(); }
}
