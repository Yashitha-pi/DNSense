package com.dnsense.server;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

public class ServerConfig {
    private String bindAddress = "127.0.0.1";
    private int port = 53530;
    private int backlog = 50;
    private int maxClients = 32;
    private int socketTimeoutMs = 30000;
    private int maxMessageBytes = 16384;

    private String upstreamHost = "1.1.1.1";
    private int upstreamPort = 53;
    private int udpTimeoutMs = 2500;
    private int udpRetries = 2;

    private boolean cacheEnabled = true;
    private int cacheMaxEntries = 1024;
    private int cacheCleanupIntervalSec = 30;
    private int negativeTtlSec = 30;

    private boolean filteringEnabled = true;
    private String policyMode = "ALLOWLIST_OVERRIDES_BLOCKLIST";
    private String databasePath = "data/dnsense.db";

    public static ServerConfig loadDefault() {
        ServerConfig cfg = new ServerConfig();
        Properties props = new Properties();
        try (InputStream is = ServerConfig.class.getClassLoader().getResourceAsStream("application.properties")) {
            if (is != null) {
                props.load(is);
            }
        } catch (IOException ignored) {}

        try (InputStream ext = new FileInputStream("application.properties")) {
            props.load(ext);
        } catch (IOException ignored) {}

        cfg.bindAddress = props.getProperty("server.bind.address", cfg.bindAddress);
        cfg.port = Integer.parseInt(props.getProperty("server.port", String.valueOf(cfg.port)));
        cfg.backlog = Integer.parseInt(props.getProperty("server.backlog", String.valueOf(cfg.backlog)));
        cfg.maxClients = Integer.parseInt(props.getProperty("server.max.clients", String.valueOf(cfg.maxClients)));
        cfg.socketTimeoutMs = Integer.parseInt(props.getProperty("server.socket.timeout.ms", String.valueOf(cfg.socketTimeoutMs)));
        cfg.maxMessageBytes = Integer.parseInt(props.getProperty("server.max.message.bytes", String.valueOf(cfg.maxMessageBytes)));

        cfg.upstreamHost = props.getProperty("dns.upstream.host", cfg.upstreamHost);
        cfg.upstreamPort = Integer.parseInt(props.getProperty("dns.upstream.port", String.valueOf(cfg.upstreamPort)));
        cfg.udpTimeoutMs = Integer.parseInt(props.getProperty("dns.udp.timeout.ms", String.valueOf(cfg.udpTimeoutMs)));
        cfg.udpRetries = Integer.parseInt(props.getProperty("dns.udp.retries", String.valueOf(cfg.udpRetries)));

        cfg.cacheEnabled = Boolean.parseBoolean(props.getProperty("cache.enabled", String.valueOf(cfg.cacheEnabled)));
        cfg.cacheMaxEntries = Integer.parseInt(props.getProperty("cache.max.entries", String.valueOf(cfg.cacheMaxEntries)));
        cfg.cacheCleanupIntervalSec = Integer.parseInt(props.getProperty("cache.cleanup.interval.sec", String.valueOf(cfg.cacheCleanupIntervalSec)));
        cfg.negativeTtlSec = Integer.parseInt(props.getProperty("cache.negative.ttl.sec", String.valueOf(cfg.negativeTtlSec)));

        cfg.filteringEnabled = Boolean.parseBoolean(props.getProperty("security.filtering.enabled", String.valueOf(cfg.filteringEnabled)));
        cfg.policyMode = props.getProperty("security.policy.mode", cfg.policyMode);
        cfg.databasePath = props.getProperty("database.path", cfg.databasePath);
        return cfg;
    }

    public String getBindAddress() { return bindAddress; }
    public void setBindAddress(String bindAddress) { this.bindAddress = bindAddress; }
    public int getPort() { return port; }
    public void setPort(int port) { this.port = port; }
    public int getBacklog() { return backlog; }
    public void setBacklog(int backlog) { this.backlog = backlog; }
    public int getMaxClients() { return maxClients; }
    public void setMaxClients(int maxClients) { this.maxClients = maxClients; }
    public int getSocketTimeoutMs() { return socketTimeoutMs; }
    public void setSocketTimeoutMs(int socketTimeoutMs) { this.socketTimeoutMs = socketTimeoutMs; }
    public int getMaxMessageBytes() { return maxMessageBytes; }
    public void setMaxMessageBytes(int maxMessageBytes) { this.maxMessageBytes = maxMessageBytes; }
    public String getUpstreamHost() { return upstreamHost; }
    public void setUpstreamHost(String upstreamHost) { this.upstreamHost = upstreamHost; }
    public int getUpstreamPort() { return upstreamPort; }
    public void setUpstreamPort(int upstreamPort) { this.upstreamPort = upstreamPort; }
    public int getUdpTimeoutMs() { return udpTimeoutMs; }
    public void setUdpTimeoutMs(int udpTimeoutMs) { this.udpTimeoutMs = udpTimeoutMs; }
    public int getUdpRetries() { return udpRetries; }
    public void setUdpRetries(int udpRetries) { this.udpRetries = udpRetries; }
    public boolean isCacheEnabled() { return cacheEnabled; }
    public void setCacheEnabled(boolean cacheEnabled) { this.cacheEnabled = cacheEnabled; }
    public int getCacheMaxEntries() { return cacheMaxEntries; }
    public void setCacheMaxEntries(int cacheMaxEntries) { this.cacheMaxEntries = cacheMaxEntries; }
    public int getCacheCleanupIntervalSec() { return cacheCleanupIntervalSec; }
    public void setCacheCleanupIntervalSec(int cacheCleanupIntervalSec) { this.cacheCleanupIntervalSec = cacheCleanupIntervalSec; }
    public int getNegativeTtlSec() { return negativeTtlSec; }
    public void setNegativeTtlSec(int negativeTtlSec) { this.negativeTtlSec = negativeTtlSec; }
    public boolean isFilteringEnabled() { return filteringEnabled; }
    public void setFilteringEnabled(boolean filteringEnabled) { this.filteringEnabled = filteringEnabled; }
    public String getPolicyMode() { return policyMode; }
    public void setPolicyMode(String policyMode) { this.policyMode = policyMode; }
    public String getDatabasePath() { return databasePath; }
    public void setDatabasePath(String databasePath) { this.databasePath = databasePath; }
}
