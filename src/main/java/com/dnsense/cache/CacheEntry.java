package com.dnsense.cache;

import com.dnsense.protocol.DnsRecordInfo;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.TimeUnit;

public class CacheEntry {
    private final String cacheKey;
    private final String domain;
    private final String recordType;
    private final String recordClass;
    private final List<DnsRecordInfo> records;
    private final long originalTtlSeconds;
    private final long insertedNanoTime;
    private final long expiresNanoTime;
    private final Instant insertedAtWallClock;
    private final Instant expiresAtWallClock;
    private final boolean negativeEntry;

    public CacheEntry(String cacheKey, String domain, String recordType, String recordClass,
                      List<DnsRecordInfo> records, long ttlSeconds, boolean negativeEntry) {
        this.cacheKey = cacheKey;
        this.domain = domain;
        this.recordType = recordType;
        this.recordClass = recordClass;
        this.records = List.copyOf(records);
        this.originalTtlSeconds = Math.max(0, ttlSeconds);
        this.insertedNanoTime = System.nanoTime();
        this.expiresNanoTime = this.insertedNanoTime + TimeUnit.SECONDS.toNanos(this.originalTtlSeconds);
        this.insertedAtWallClock = Instant.now();
        this.expiresAtWallClock = this.insertedAtWallClock.plusSeconds(this.originalTtlSeconds);
        this.negativeEntry = negativeEntry;
    }

    public boolean isExpired() {
        if (originalTtlSeconds <= 0) {
            return true;
        }
        return System.nanoTime() >= expiresNanoTime;
    }

    public long getRemainingTtlSeconds() {
        long remainingNanos = expiresNanoTime - System.nanoTime();
        if (remainingNanos <= 0) {
            return 0;
        }
        return TimeUnit.NANOSECONDS.toSeconds(remainingNanos);
    }

    public String getCacheKey() { return cacheKey; }
    public String getDomain() { return domain; }
    public String getRecordType() { return recordType; }
    public String getRecordClass() { return recordClass; }
    public List<DnsRecordInfo> getRecords() { return records; }
    public long getOriginalTtlSeconds() { return originalTtlSeconds; }
    public Instant getInsertedAtWallClock() { return insertedAtWallClock; }
    public Instant getExpiresAtWallClock() { return expiresAtWallClock; }
    public boolean isNegativeEntry() { return negativeEntry; }
}
