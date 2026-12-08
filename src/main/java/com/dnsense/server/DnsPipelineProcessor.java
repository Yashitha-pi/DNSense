package com.dnsense.server;

import com.dnsense.cache.CacheEntry;
import com.dnsense.cache.CacheManager;
import com.dnsense.database.QueryRepository;
import com.dnsense.dns.DNSForwarder;
import com.dnsense.monitoring.EventPublisher;
import com.dnsense.monitoring.ProcessingEvent;
import com.dnsense.monitoring.StatisticsService;
import com.dnsense.protocol.DnsRecordInfo;
import com.dnsense.protocol.RequestMessage;
import com.dnsense.protocol.ResponseMessage;
import com.dnsense.security.DomainFilter;
import com.dnsense.security.DomainValidator;
import org.xbill.DNS.Rcode;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class DnsPipelineProcessor {
    private final DomainFilter domainFilter;
    private final CacheManager cacheManager;
    private final DNSForwarder dnsForwarder;
    private final EventPublisher eventPublisher;
    private final StatisticsService statisticsService;
    private final QueryRepository queryRepository;
    private final ServerConfig config;

    public DnsPipelineProcessor(DomainFilter domainFilter, CacheManager cacheManager,
                                DNSForwarder dnsForwarder, EventPublisher eventPublisher,
                                StatisticsService statisticsService, QueryRepository queryRepository,
                                ServerConfig config) {
        this.domainFilter = domainFilter;
        this.cacheManager = cacheManager;
        this.dnsForwarder = dnsForwarder;
        this.eventPublisher = eventPublisher;
        this.statisticsService = statisticsService;
        this.queryRepository = queryRepository;
        this.config = config;
    }

    public ResponseMessage processLookup(RequestMessage req, String clientIp, int clientPort,
                                         String serverIp, int serverPort, int rawMessageBytes,
                                         String connectedTimestamp) {
        long pipelineStartNano = System.nanoTime();
        String reqId = req.getRequestId();
        String rawDomain = req.getDomain();
        String recordType = (req.getRecordType() == null || req.getRecordType().isBlank())
                ? "A" : req.getRecordType().trim().toUpperCase();

        emit(reqId, 1, "CLIENT_CONNECTED", "SUCCESS", connectedTimestamp, connectedTimestamp, 0,
                "TCP socket connection active from " + clientIp + ":" + clientPort,
                Map.of("clientIp", clientIp, "clientPort", clientPort, "serverIp", serverIp, "serverPort", serverPort));

        String t2 = Instant.now().toString();
        emit(reqId, 2, "TCP_REQUEST_RECEIVED", "SUCCESS", t2, t2, 0,
                "Received " + rawMessageBytes + "-byte framed JSON payload over TCP socket",
                Map.of("messageSizeBytes", rawMessageBytes, "protocol", "TCP/NDJSON"));

        String t3 = Instant.now().toString();
        if (!"A".equals(recordType) && !"AAAA".equals(recordType)) {
            emit(reqId, 3, "REQUEST_PARSED", "FAILED", t3, t3, 0,
                    "Unsupported DNS record type requested: " + recordType,
                    Map.of("requestedType", recordType));
            skipRemaining(reqId, 4, 16, "Skipped due to invalid record type");
            return finishAndLog(reqId, clientIp, rawDomain != null ? rawDomain : "", recordType,
                    "N/A", "N/A", "INVALID_REQUEST", "ERR_UNSUPPORTED_TYPE",
                    "Only A and AAAA record types are supported", List.of(), pipelineStartNano);
        }
        emit(reqId, 3, "REQUEST_PARSED", "SUCCESS", t3, t3, 0,
                "Parsed LOOKUP command for record type " + recordType,
                Map.of("command", "LOOKUP", "recordType", recordType));

        String t4Start = Instant.now().toString();
        long s4 = System.nanoTime();
        String normalizedDomain = DomainValidator.normalize(rawDomain);
        boolean validDomain = DomainValidator.isValidDomain(normalizedDomain);
        long d4 = (System.nanoTime() - s4) / 1_000_000L;
        String t4End = Instant.now().toString();

        if (!validDomain) {
            emit(reqId, 4, "DOMAIN_VALIDATION", "FAILED", t4Start, t4End, d4,
                    "Invalid domain syntax: '" + rawDomain + "'",
                    Map.of("rawDomain", String.valueOf(rawDomain)));
            skipRemaining(reqId, 5, 16, "Skipped due to domain validation failure");
            return finishAndLog(reqId, clientIp, String.valueOf(rawDomain), recordType,
                    "N/A", "N/A", "INVALID_DOMAIN", "ERR_INVALID_DOMAIN",
                    "Malformed or invalid domain name", List.of(), pipelineStartNano);
        }
        emit(reqId, 4, "DOMAIN_VALIDATION", "SUCCESS", t4Start, t4End, d4,
                "Normalized domain to '" + normalizedDomain + "'",
                Map.of("rawDomain", rawDomain, "normalizedDomain", normalizedDomain));

        String t5Start = Instant.now().toString();
        long s5 = System.nanoTime();
        String blockMatch = domainFilter.getBlocklistManager().findMatchingRule(normalizedDomain);
        String allowMatch = domainFilter.getAllowlistManager().findMatchingRule(normalizedDomain);
        DomainFilter.FilterDecision decision = domainFilter.evaluate(normalizedDomain);
        long d5 = (System.nanoTime() - s5) / 1_000_000L;
        String t5End = Instant.now().toString();

        emit(reqId, 5, "SECURITY_POLICY_CHECK", "SUCCESS", t5Start, t5End, d5,
                "Evaluating security rules under mode " + domainFilter.getPolicyMode(),
                Map.of("policyMode", domainFilter.getPolicyMode().name(), "filteringEnabled", domainFilter.isFilteringEnabled()));

        emit(reqId, 6, "BLOCKLIST_CHECK", blockMatch != null ? "BLOCKED" : "SUCCESS", t5Start, t5End, 0,
                blockMatch != null ? "Matched blocklist rule: " + blockMatch : "No matching blocklist entry",
                Map.of("domain", normalizedDomain, "matchedBlockRule", blockMatch != null ? blockMatch : "NONE"));

        emit(reqId, 7, "ALLOWLIST_CHECK", "SUCCESS", t5Start, t5End, 0,
                allowMatch != null ? "Matched allowlist rule: " + allowMatch : "No matching allowlist entry",
                Map.of("domain", normalizedDomain, "matchedAllowRule", allowMatch != null ? allowMatch : "NONE"));

        if (!decision.allowed()) {
            skipRemaining(reqId, 8, 15, "Skipped because domain was blocked by local security policy (" + decision.matchedRule() + ")");
            ResponseMessage blockedResp = finishAndLog(reqId, clientIp, normalizedDomain, recordType,
                    "BLOCKED", "BYPASSED", "BLOCKED", "ERR_DOMAIN_BLOCKED",
                    decision.reason(), List.of(), pipelineStartNano);
            blockedResp.setSecurityDecision("BLOCKED");
            return blockedResp;
        }

        String upstreamServer = dnsForwarder.getUpstreamHost() + ":" + dnsForwarder.getUpstreamPort();
        String cacheKey = com.dnsense.cache.DNSCache.buildKey(normalizedDomain, recordType, upstreamServer);

        String t8Start = Instant.now().toString();
        long s8 = System.nanoTime();
        CacheEntry cached = cacheManager.lookup(cacheKey);
        long d8 = (System.nanoTime() - s8) / 1_000_000L;
        String t8End = Instant.now().toString();

        Map<String, Object> cacheDetails = new LinkedHashMap<>();
        cacheDetails.put("cacheKey", cacheKey);
        cacheDetails.put("domain", normalizedDomain);
        cacheDetails.put("recordType", recordType);
        cacheDetails.put("cacheEnabled", cacheManager.getCache().isEnabled());

        if (cached != null) {
            cacheDetails.put("hit", true);
            cacheDetails.put("remainingTtlSeconds", cached.getRemainingTtlSeconds());
            cacheDetails.put("originalTtlSeconds", cached.getOriginalTtlSeconds());

            emit(reqId, 8, "DNS_CACHE_LOOKUP", "SUCCESS", t8Start, t8End, d8,
                    "Cache entry located for key " + cacheKey, cacheDetails);
            emit(reqId, 9, "CACHE_HIT_OR_MISS", "SUCCESS", t8End, t8End, 0,
                    "CACHE HIT (Remaining TTL: " + cached.getRemainingTtlSeconds() + "s)", cacheDetails);

            skipRemaining(reqId, 10, 15, "Skipped UDP upstream query because valid cached DNS records were found");

            List<DnsRecordInfo> adjustedRecords = cached.getRecords().stream()
                    .map(r -> new DnsRecordInfo(r.getName(), r.getType(), r.getAddress(), cached.getRemainingTtlSeconds()))
                    .toList();

            return finishAndLog(reqId, clientIp, normalizedDomain, recordType,
                    "ALLOWED", "HIT", "SUCCESS", null, null, adjustedRecords, pipelineStartNano);
        }

        cacheDetails.put("hit", false);
        emit(reqId, 8, "DNS_CACHE_LOOKUP", "SUCCESS", t8Start, t8End, d8,
                "Cache lookup completed; no valid entry present", cacheDetails);
        emit(reqId, 9, "CACHE_HIT_OR_MISS", "SUCCESS", t8End, t8End, 0,
                "CACHE MISS — forwarding query to upstream resolver " + upstreamServer, cacheDetails);

        String t10Start = Instant.now().toString();
        try {
            final DNSForwarder.ForwardResult[] holder = new DNSForwarder.ForwardResult[1];
            CacheEntry resolvedEntry = cacheManager.resolveSingleFlight(cacheKey, () -> {
                try {
                    DNSForwarder.ForwardResult res = dnsForwarder.forward(normalizedDomain, recordType);
                    holder[0] = res;
                    long ttlToCache = res.parsedResponse().rcode() == Rcode.NXDOMAIN
                            ? config.getNegativeTtlSec()
                            : res.parsedResponse().minTtlSeconds();
                    return new CacheEntry(
                            cacheKey,
                            normalizedDomain,
                            recordType,
                            "IN",
                            res.parsedResponse().records(),
                            ttlToCache,
                            res.parsedResponse().rcode() == Rcode.NXDOMAIN
                    );
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });

            DNSForwarder.ForwardResult fwd = holder[0];
            if (fwd != null) {
                Map<String, Object> udpDetails = new LinkedHashMap<>();
                udpDetails.put("upstreamServer", fwd.upstreamServer());
                udpDetails.put("protocol", "UDP");
                udpDetails.put("transactionId", fwd.transactionId());
                udpDetails.put("attemptsUsed", fwd.attemptsUsed());
                udpDetails.put("rttMs", fwd.rttMs());
                udpDetails.put("rcode", fwd.parsedResponse().rcodeName());

                emit(reqId, 10, "UDP_DNS_FORWARDING", "SUCCESS", fwd.sentTimestamp(), fwd.sentTimestamp(), 0,
                        "Sent DNS wire query (TxID=" + fwd.transactionId() + ") via UDP to " + fwd.upstreamServer(), udpDetails);
                emit(reqId, 11, "WAITING_UPSTREAM_RESPONSE", "SUCCESS", fwd.sentTimestamp(), fwd.receivedTimestamp(), fwd.rttMs(),
                        "Received UDP datagram in " + fwd.rttMs() + "ms (attempt " + fwd.attemptsUsed() + ")", udpDetails);
                emit(reqId, 12, "UPSTREAM_RESPONSE_RECEIVED", "SUCCESS", fwd.receivedTimestamp(), fwd.receivedTimestamp(), 0,
                        "Upstream RCODE=" + fwd.parsedResponse().rcodeName(), udpDetails);
                emit(reqId, 13, "DNS_RESPONSE_VALIDATION", "SUCCESS", fwd.receivedTimestamp(), fwd.receivedTimestamp(), 0,
                        "Validated TxID=" + fwd.transactionId() + ", QR flag, and Question section", udpDetails);

                List<DnsRecordInfo> records = fwd.parsedResponse().records();
                emit(reqId, 14, "DNS_RECORD_EXTRACTION", "SUCCESS", fwd.receivedTimestamp(), fwd.receivedTimestamp(), 0,
                        "Extracted " + records.size() + " " + recordType + " record(s)",
                        Map.of("answerCount", records.size(), "minTtl", fwd.parsedResponse().minTtlSeconds()));

                String t15 = Instant.now().toString();
                boolean stored = cacheManager.getCache().isEnabled() && resolvedEntry.getOriginalTtlSeconds() > 0;
                emit(reqId, 15, "CACHE_STORAGE", stored ? "SUCCESS" : "SKIPPED", t15, t15, 0,
                        stored ? "Stored in bounded LRU cache (TTL=" + resolvedEntry.getOriginalTtlSeconds() + "s)"
                               : "Not cached (TTL=0 or caching disabled)",
                        Map.of("cacheKey", cacheKey, "stored", stored));

                if (fwd.parsedResponse().rcode() == Rcode.NXDOMAIN) {
                    return finishAndLog(reqId, clientIp, normalizedDomain, recordType,
                            "ALLOWED", "MISS", "UPSTREAM_FAILURE", "ERR_NXDOMAIN",
                            "Domain does not exist (NXDOMAIN)", List.of(), pipelineStartNano);
                }

                return finishAndLog(reqId, clientIp, normalizedDomain, recordType,
                        "ALLOWED", "MISS", "SUCCESS", null, null, records, pipelineStartNano);
            } else {
                skipRemaining(reqId, 10, 15, "Coalesced with concurrent identical in-flight upstream query");
                return finishAndLog(reqId, clientIp, normalizedDomain, recordType,
                        "ALLOWED", "MISS", "SUCCESS", null, null,
                        resolvedEntry != null ? resolvedEntry.getRecords() : List.of(), pipelineStartNano);
            }
        } catch (Exception ex) {
            String errTs = Instant.now().toString();
            String msg = ex.getCause() != null ? ex.getCause().getMessage() : ex.getMessage();
            emit(reqId, 10, "UDP_DNS_FORWARDING", "FAILED", t10Start, errTs, 0,
                    "Upstream UDP resolution failed: " + msg,
                    Map.of("upstreamServer", upstreamServer, "error", String.valueOf(msg)));
            skipRemaining(reqId, 11, 15, "Skipped due to upstream UDP failure");
            return finishAndLog(reqId, clientIp, normalizedDomain, recordType,
                    "ALLOWED", "MISS", "UPSTREAM_FAILURE", "ERR_UPSTREAM_TIMEOUT",
                    "Upstream DNS resolver failed: " + msg, List.of(), pipelineStartNano);
        }
    }

    private ResponseMessage finishAndLog(String reqId, String clientIp, String domain, String recordType,
                                         String securityDecision, String cacheStatus, String status,
                                         String errorCode, String errorMessage,
                                         List<DnsRecordInfo> records, long pipelineStartNano) {
        String upstreamServer = dnsForwarder.getUpstreamHost() + ":" + dnsForwarder.getUpstreamPort();
        long totalMs = (System.nanoTime() - pipelineStartNano) / 1_000_000L;

        String t16 = Instant.now().toString();
        String recordsSummary = records.isEmpty() ? "-" :
                String.join(", ", records.stream().map(r -> r.getAddress() + " (TTL " + r.getTtl() + "s)").toList());
        try {
            if (queryRepository != null) {
                queryRepository.insertHistory(reqId, t16, clientIp, domain, recordType,
                        securityDecision, cacheStatus, status, recordsSummary, upstreamServer, totalMs);
            }
            emit(reqId, 16, "QUERY_LOGGING", "SUCCESS", t16, t16, 0,
                    "Persisted query audit record to SQLite", Map.of("requestId", reqId));
        } catch (Exception e) {
            emit(reqId, 16, "QUERY_LOGGING", "FAILED", t16, t16, 0,
                    "Failed to persist query log: " + e.getMessage(), Map.of());
        }

        statisticsService.recordRequest(status, cacheStatus, totalMs);

        String t17 = Instant.now().toString();
        emit(reqId, 17, "TCP_RESPONSE_SENT", "SUCCESS", t17, t17, 0,
                "Serialized framed JSON response (" + status + ") to TCP client",
                Map.of("status", status, "recordCount", records.size()));
        emit(reqId, 18, "REQUEST_COMPLETED", "SUCCESS".equals(status) ? "SUCCESS" : ("BLOCKED".equals(status) ? "BLOCKED" : "FAILED"),
                t17, t17, totalMs,
                "Pipeline finished in " + totalMs + "ms with final status " + status,
                Map.of("totalDurationMs", totalMs, "finalStatus", status));

        ResponseMessage resp = new ResponseMessage();
        resp.setRequestId(reqId);
        resp.setStatus(status);
        resp.setErrorCode(errorCode);
        resp.setErrorMessage(errorMessage);
        resp.setDomain(domain);
        resp.setRecordType(recordType);
        resp.setRecords(records);
        resp.setCacheStatus(cacheStatus);
        resp.setSecurityDecision(securityDecision);
        resp.setUpstreamResolver(upstreamServer);
        resp.setProcessingTimeMs(totalMs);
        return resp;
    }

    private void emit(String reqId, int order, String stage, String status,
                      String start, String end, long durationMs, String message, Map<String, Object> details) {
        eventPublisher.publish(new ProcessingEvent(reqId, order, stage, status, start, end, durationMs, message, details));
    }

    private void skipRemaining(String reqId, int fromOrder, int toOrder, String reason) {
        String[] stageNames = {
                "", "CLIENT_CONNECTED", "TCP_REQUEST_RECEIVED", "REQUEST_PARSED",
                "DOMAIN_VALIDATION", "SECURITY_POLICY_CHECK", "BLOCKLIST_CHECK",
                "ALLOWLIST_CHECK", "DNS_CACHE_LOOKUP", "CACHE_HIT_OR_MISS",
                "UDP_DNS_FORWARDING", "WAITING_UPSTREAM_RESPONSE", "UPSTREAM_RESPONSE_RECEIVED",
                "DNS_RESPONSE_VALIDATION", "DNS_RECORD_EXTRACTION", "CACHE_STORAGE",
                "QUERY_LOGGING", "TCP_RESPONSE_SENT", "REQUEST_COMPLETED"
        };
        String now = Instant.now().toString();
        for (int i = fromOrder; i <= toOrder; i++) {
            emit(reqId, i, stageNames[i], "SKIPPED", now, now, 0, reason, Map.of());
        }
    }
}
