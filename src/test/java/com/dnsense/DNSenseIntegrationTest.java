package com.dnsense;

import com.dnsense.cache.CacheEntry;
import com.dnsense.cache.DNSCache;
import com.dnsense.client.DNSClient;
import com.dnsense.monitoring.ProcessingEvent;
import com.dnsense.protocol.DnsRecordInfo;
import com.dnsense.protocol.ResponseMessage;
import com.dnsense.security.AllowlistManager;
import com.dnsense.security.BlocklistManager;
import com.dnsense.security.DomainFilter;
import com.dnsense.security.DomainValidator;
import com.dnsense.server.DNSServer;
import com.dnsense.server.ServerConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

public class DNSenseIntegrationTest {
    private DNSServer server;
    private Path tempDb;

    @BeforeEach
    void setUp() throws Exception {
        tempDb = Files.createTempFile("dnsense-test-", ".db");
        ServerConfig cfg = new ServerConfig();
        cfg.setBindAddress("127.0.0.1");
        cfg.setPort(0);
        cfg.setDatabasePath(tempDb.toString());
        server = new DNSServer(cfg);
        server.start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) server.close();
        if (tempDb != null) Files.deleteIfExists(tempDb);
    }

    @Test
    void testDomainNormalizationAndSubdomainBoundaryMatching() {
        assertTrue(DomainValidator.isValidDomain("Example.COM."));
        assertEquals("example.com", DomainValidator.normalize("  Example.COM. "));
        assertFalse(DomainValidator.isValidDomain("invalid..domain"));
        assertFalse(DomainValidator.isValidDomain("-bad.com"));

        assertTrue(DomainValidator.matchesDomainOrSubdomain("example.com", "example.com"));
        assertTrue(DomainValidator.matchesDomainOrSubdomain("sub.example.com", "example.com"));
        assertFalse(DomainValidator.matchesDomainOrSubdomain("notexample.com", "example.com"));
    }

    @Test
    void testSecurityPolicyPrecedence() {
        BlocklistManager block = new BlocklistManager(null);
        AllowlistManager allow = new AllowlistManager(null);
        block.addDomain("example.com", "TEST");
        allow.addDomain("safe.example.com", "TEST");

        DomainFilter filter = new DomainFilter(block, allow);
        filter.setPolicyMode(DomainFilter.PolicyMode.ALLOWLIST_OVERRIDES_BLOCKLIST);

        assertFalse(filter.evaluate("ads.example.com").allowed());
        assertTrue(filter.evaluate("safe.example.com").allowed());

        filter.setPolicyMode(DomainFilter.PolicyMode.BLOCKLIST_OVERRIDES_ALLOWLIST);
        assertFalse(filter.evaluate("safe.example.com").allowed());
    }

    @Test
    void testBoundedLruCacheAndTtlExpiry() throws InterruptedException {
        DNSCache cache = new DNSCache(16);
        for (int i = 0; i < 20; i++) {
            cache.put(new CacheEntry("k" + i, "d" + i + ".com", "A", "IN",
                    List.of(new DnsRecordInfo("d" + i + ".com", "A", "1.2.3." + i, 60)), 60, false));
        }
        assertEquals(16, cache.size(), "Cache must enforce bounded max entries via LRU eviction");

        cache.put(new CacheEntry("shortKey", "short.com", "A", "IN",
                List.of(new DnsRecordInfo("short.com", "A", "9.9.9.9", 1)), 1, false));
        assertNotNull(cache.get("shortKey"));
        Thread.sleep(1150);
        assertNull(cache.get("shortKey"), "Expired entry must never be returned");
    }

    @Test
    void testTcpMultiClientAndBlockedPipelineStages() throws Exception {
        server.getDomainFilter().getBlocklistManager().addDomain("blocked-unit.test", "TEST");

        try (DNSClient client1 = new DNSClient("127.0.0.1", server.getLocalPort());
             DNSClient client2 = new DNSClient("127.0.0.1", server.getLocalPort())) {
            client1.connect();
            client2.connect();

            List<ProcessingEvent> events = new CopyOnWriteArrayList<>();
            client1.addEventListener(events::add);
            client1.subscribeToLiveEvents();

            ExecutorService pool = Executors.newFixedThreadPool(2);
            Future<ResponseMessage> f1 = pool.submit(() -> client1.lookup("blocked-unit.test", "A"));
            Future<ResponseMessage> f2 = pool.submit(() -> client2.lookup("bad..domain", "A"));

            ResponseMessage r1 = f1.get();
            ResponseMessage r2 = f2.get();

            assertEquals("BLOCKED", r1.getStatus());
            assertEquals("BLOCKED", r1.getSecurityDecision());
            assertEquals("INVALID_DOMAIN", r2.getStatus());

            Thread.sleep(150);
            assertTrue(events.stream().anyMatch(e -> e.getRequestId().equals(r1.getRequestId())
                    && "UDP_DNS_FORWARDING".equals(e.getStage())
                    && "SKIPPED".equals(e.getStatus())),
                    "Blocked requests must skip UDP DNS forwarding");
            pool.shutdownNow();
        }
    }
}
