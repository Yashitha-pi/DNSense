package com.dnsense.server;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

public class ClientSessionInfo {
    private final String sessionId;
    private final String clientIp;
    private final int clientPort;
    private final Instant connectedAt;
    private volatile Instant lastActivity;
    private volatile String status;
    private final AtomicLong requestCount = new AtomicLong(0);

    public ClientSessionInfo(String sessionId, String clientIp, int clientPort) {
        this.sessionId = sessionId;
        this.clientIp = clientIp;
        this.clientPort = clientPort;
        this.connectedAt = Instant.now();
        this.lastActivity = this.connectedAt;
        this.status = "CONNECTED";
    }

    public void recordActivity() {
        this.lastActivity = Instant.now();
        this.requestCount.incrementAndGet();
    }

    public void markDisconnected() {
        this.status = "DISCONNECTED";
        this.lastActivity = Instant.now();
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("sessionId", sessionId);
        map.put("clientIp", clientIp);
        map.put("clientPort", clientPort);
        map.put("connectedAt", connectedAt.toString());
        map.put("lastActivity", lastActivity.toString());
        map.put("status", status);
        map.put("requestCount", requestCount.get());
        return map;
    }

    public String getSessionId() { return sessionId; }
    public String getClientIp() { return clientIp; }
    public int getClientPort() { return clientPort; }
}
