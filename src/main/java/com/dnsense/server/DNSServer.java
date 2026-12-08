package com.dnsense.server;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dnsense.cache.CacheManager;
import com.dnsense.cache.DNSCache;
import com.dnsense.database.DatabaseManager;
import com.dnsense.database.QueryRepository;
import com.dnsense.dns.DNSForwarder;
import com.dnsense.monitoring.EventPublisher;
import com.dnsense.monitoring.StatisticsService;
import com.dnsense.security.AllowlistManager;
import com.dnsense.security.BlocklistManager;
import com.dnsense.security.DomainFilter;

public class DNSServer implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(DNSServer.class);

    private final ServerConfig config;
    private final DatabaseManager databaseManager;
    private final QueryRepository queryRepository;
    private final DomainFilter domainFilter;
    private final DNSCache dnsCache;
    private final CacheManager cacheManager;
    private final DNSForwarder dnsForwarder;
    private final EventPublisher eventPublisher;
    private final StatisticsService statisticsService;
    private final DnsPipelineProcessor pipelineProcessor;

    private final ExecutorService clientExecutor;
    private final ConcurrentHashMap<String, ClientSessionInfo> sessions = new ConcurrentHashMap<>();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public DNSServer(ServerConfig config) throws Exception {
        this.config = config;
        this.databaseManager = new DatabaseManager(config.getDatabasePath());
        this.queryRepository = new QueryRepository(databaseManager);

        BlocklistManager blocklistManager = new BlocklistManager(queryRepository);
        AllowlistManager allowlistManager = new AllowlistManager(queryRepository);
        seedInitialListsIfEmpty(blocklistManager, allowlistManager);

        this.domainFilter = new DomainFilter(blocklistManager, allowlistManager);
        this.domainFilter.setFilteringEnabled(config.isFilteringEnabled());
        this.domainFilter.setPolicyMode(DomainFilter.PolicyMode.valueOf(config.getPolicyMode()));

        this.dnsCache = new DNSCache(config.getCacheMaxEntries());
        this.dnsCache.setEnabled(config.isCacheEnabled());
        this.cacheManager = new CacheManager(dnsCache, config.getCacheCleanupIntervalSec());

        this.dnsForwarder = new DNSForwarder(
                config.getUpstreamHost(), config.getUpstreamPort(),
                config.getUdpTimeoutMs(), config.getUdpRetries()
        );

        this.eventPublisher = new EventPublisher();
        this.statisticsService = new StatisticsService();
        this.pipelineProcessor = new DnsPipelineProcessor(
                domainFilter, cacheManager, dnsForwarder,
                eventPublisher, statisticsService, queryRepository, config
        );

        int poolSize = Math.max(4, config.getMaxClients());
        this.clientExecutor = new ThreadPoolExecutor(
                4, poolSize,
                60L, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(poolSize * 2),
                r -> {
                    Thread t = new Thread(r, "dnsense-client-worker");
                    t.setDaemon(true);
                    return t;
                }
        );
    }

    private void seedInitialListsIfEmpty(BlocklistManager blocklist, AllowlistManager allowlist) {
        try {
            if (blocklist.getAllDomains().isEmpty() && Files.exists(Path.of("data/sample_blocklist.txt"))) {
                blocklist.importFromFile(Path.of("data"), Path.of("data/sample_blocklist.txt"));
            }
            if (allowlist.getAllDomains().isEmpty() && Files.exists(Path.of("data/sample_allowlist.txt"))) {
                for (String line : Files.readAllLines(Path.of("data/sample_allowlist.txt"))) {
                    String s = line.trim();
                    if (!s.isEmpty() && !s.startsWith("#")) {
                        allowlist.addDomain(s, "INITIAL_SEED");
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Could not seed initial blocklist/allowlist: {}", e.getMessage());
        }
    }

    public void start() throws IOException {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        InetAddress bindAddr = InetAddress.getByName(config.getBindAddress());
        this.serverSocket = new ServerSocket(config.getPort(), config.getBacklog(), bindAddr);
        log.info("DNSense TCP Server bound and listening on {}:{}", config.getBindAddress(), getLocalPort());

        this.acceptThread = new Thread(this::acceptLoop, "dnsense-tcp-acceptor");
        this.acceptThread.setDaemon(true);
        this.acceptThread.start();
    }

    private void acceptLoop() {
        while (running.get() && !serverSocket.isClosed()) {
            try {
                Socket clientSocket = serverSocket.accept();
                String sessionId = UUID.randomUUID().toString().substring(0, 8);
                String clientIp = clientSocket.getInetAddress().getHostAddress();
                int clientPort = clientSocket.getPort();

                ClientSessionInfo info = new ClientSessionInfo(sessionId, clientIp, clientPort);
                sessions.put(sessionId, info);
                statisticsService.incrementConnections();
                log.info("Accepted TCP client [{}] from {}:{}", sessionId, clientIp, clientPort);

                try {
                    clientExecutor.execute(new ClientHandler(clientSocket, info, this, config));
                } catch (RejectedExecutionException full) {
                    log.warn("Server connection pool saturated; rejecting {}:{}", clientIp, clientPort);
                    onClientDisconnected(sessionId);
                    clientSocket.close();
                }
            } catch (SocketException se) {
                if (running.get()) {
                    log.error("ServerSocket error: {}", se.getMessage());
                }
            } catch (IOException e) {
                if (running.get()) {
                    log.error("Error accepting client connection", e);
                }
            }
        }
    }

    public void onClientDisconnected(String sessionId) {
        if (sessions.remove(sessionId) != null) {
            statisticsService.decrementConnections();
        }
    }

    public List<Map<String, Object>> getConnectedClientsSnapshot() {
        return sessions.values().stream().map(ClientSessionInfo::toMap).toList();
    }

    public int getLocalPort() {
        return serverSocket != null ? serverSocket.getLocalPort() : config.getPort();
    }

    public boolean isRunning() { return running.get(); }
    public DomainFilter getDomainFilter() { return domainFilter; }
    public DNSCache getDnsCache() { return dnsCache; }
    public DNSForwarder getDnsForwarder() { return dnsForwarder; }
    public EventPublisher getEventPublisher() { return eventPublisher; }
    public StatisticsService getStatisticsService() { return statisticsService; }
    public QueryRepository getQueryRepository() { return queryRepository; }
    public DnsPipelineProcessor getPipelineProcessor() { return pipelineProcessor; }

    @Override
    public void close() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        log.info("Shutting down DNSense TCP Server...");
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException ignored) {}

        clientExecutor.shutdownNow();
        cacheManager.close();
        databaseManager.close();
        log.info("DNSense TCP Server stopped cleanly.");
    }
}
