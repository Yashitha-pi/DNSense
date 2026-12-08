package com.dnsense.server;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.dnsense.monitoring.ProcessingEvent;
import com.dnsense.protocol.MessageCodec;
import com.dnsense.protocol.RequestMessage;
import com.dnsense.protocol.ResponseMessage;
import com.dnsense.security.DomainFilter;

public class ClientHandler implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(ClientHandler.class);

    private final Socket clientSocket;
    private final ClientSessionInfo sessionInfo;
    private final DNSServer server;
    private final ServerConfig config;
    private Consumer<ProcessingEvent> eventListener;

    public ClientHandler(Socket clientSocket, ClientSessionInfo sessionInfo, DNSServer server, ServerConfig config) {
        this.clientSocket = clientSocket;
        this.sessionInfo = sessionInfo;
        this.server = server;
        this.config = config;
    }

    @Override
    public void run() {
        String clientIp = sessionInfo.getClientIp();
        int clientPort = sessionInfo.getClientPort();
        String serverIp = clientSocket.getLocalAddress().getHostAddress();
        int serverPort = clientSocket.getLocalPort();

        try (Socket socket = this.clientSocket;
             InputStream in = socket.getInputStream();
             OutputStream out = socket.getOutputStream()) {

            socket.setSoTimeout(config.getSocketTimeoutMs());

            while (!socket.isClosed() && server.isRunning()) {
                String rawLine;
                try {
                    rawLine = MessageCodec.readLineBounded(in, config.getMaxMessageBytes());
                } catch (SocketTimeoutException timeout) {
                    continue;
                } catch (IOException frameErr) {
                    log.warn("Framing/socket error from {}:{}: {}", clientIp, clientPort, frameErr.getMessage());
                    try {
                        MessageCodec.writeFramedMessage(out, ResponseMessage.error(
                                "UNKNOWN", "INVALID_REQUEST", "ERR_FRAME_ERROR", frameErr.getMessage()));
                    } catch (IOException ignored) {}
                    break;
                }

                if (rawLine == null) {
                    break;
                }
                if (rawLine.isBlank()) {
                    continue;
                }

                sessionInfo.recordActivity();
                int rawBytes = rawLine.getBytes(StandardCharsets.UTF_8).length;

                RequestMessage request;
                try {
                    request = MessageCodec.decodeRequest(rawLine);
                } catch (Exception parseEx) {
                    MessageCodec.writeFramedMessage(out, ResponseMessage.error(
                            "UNKNOWN", "INVALID_REQUEST", "ERR_MALFORMED_JSON", "Invalid JSON request structure"));
                    continue;
                }

                if (request.getRequestId() == null || request.getRequestId().isBlank()
                        || request.getCommand() == null || request.getCommand().isBlank()) {
                    MessageCodec.writeFramedMessage(out, ResponseMessage.error(
                            request.getRequestId(), "INVALID_REQUEST", "ERR_MISSING_FIELDS",
                            "Both 'requestId' and 'command' are required"));
                    continue;
                }

                ResponseMessage response = dispatchCommand(request, out, clientIp, clientPort, serverIp, serverPort, rawBytes);
                MessageCodec.writeFramedMessage(out, response);
            }
        } catch (IOException e) {
            log.debug("Client {}:{} disconnected: {}", clientIp, clientPort, e.getMessage());
        } finally {
            if (eventListener != null) {
                server.getEventPublisher().unsubscribe(eventListener);
            }
            sessionInfo.markDisconnected();
            server.onClientDisconnected(sessionInfo.getSessionId());
        }
    }

    private ResponseMessage dispatchCommand(RequestMessage req, OutputStream out,
                                            String clientIp, int clientPort,
                                            String serverIp, int serverPort, int rawBytes) {
        String cmd = req.getCommand().trim().toUpperCase();
        String reqId = req.getRequestId();

        return switch (cmd) {
            case "LOOKUP" -> server.getPipelineProcessor().processLookup(
                    req, clientIp, clientPort, serverIp, serverPort, rawBytes, Instant.now().toString());

            case "PING" -> {
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("pong", Instant.now().toString()));
                yield r;
            }

            case "SUBSCRIBE_EVENTS" -> {
                if (eventListener == null) {
                    eventListener = event -> {
                        try {
                            MessageCodec.writeFramedMessage(out, event);
                        } catch (IOException ignored) {}
                    };
                    server.getEventPublisher().subscribe(eventListener);
                }
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("subscribed", true));
                yield r;
            }

            case "GET_STATS" -> {
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(server.getStatisticsService().snapshot(
                        server.getDnsCache().size(),
                        server.getDnsCache().getMaxEntries(),
                        server.getDnsCache().isEnabled(),
                        server.getDomainFilter().isFilteringEnabled()
                ));
                yield r;
            }

            case "GET_CACHE" -> {
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of(
                        "entries", server.getDnsCache().snapshotEntries(),
                        "enabled", server.getDnsCache().isEnabled(),
                        "maxEntries", server.getDnsCache().getMaxEntries(),
                        "hits", server.getDnsCache().getHits(),
                        "misses", server.getDnsCache().getMisses(),
                        "evictions", server.getDnsCache().getEvictions()
                ));
                yield r;
            }

            case "CLEAR_CACHE" -> {
                server.getDnsCache().clear();
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("cleared", true));
                yield r;
            }

            case "REMOVE_CACHE" -> {
                boolean removed = server.getDnsCache().removeByDomain(req.getDomain());
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("removed", removed));
                yield r;
            }

            case "GET_RULES" -> {
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of(
                        "blocklist", server.getDomainFilter().getBlocklistManager().getAllDomains(),
                        "allowlist", server.getDomainFilter().getAllowlistManager().getAllDomains(),
                        "filteringEnabled", server.getDomainFilter().isFilteringEnabled(),
                        "policyMode", server.getDomainFilter().getPolicyMode().name()
                ));
                yield r;
            }

            case "ADD_BLOCK" -> {
                boolean added = server.getDomainFilter().getBlocklistManager().addDomain(req.getDomain(), "ADMIN_UI");
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus(added ? "SUCCESS" : "INVALID_DOMAIN");
                r.setData(Map.of("added", added));
                yield r;
            }

            case "REMOVE_BLOCK" -> {
                boolean removed = server.getDomainFilter().getBlocklistManager().removeDomain(req.getDomain());
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("removed", removed));
                yield r;
            }

            case "ADD_ALLOW" -> {
                boolean added = server.getDomainFilter().getAllowlistManager().addDomain(req.getDomain(), "ADMIN_UI");
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus(added ? "SUCCESS" : "INVALID_DOMAIN");
                r.setData(Map.of("added", added));
                yield r;
            }

            case "REMOVE_ALLOW" -> {
                boolean removed = server.getDomainFilter().getAllowlistManager().removeDomain(req.getDomain());
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("removed", removed));
                yield r;
            }

            case "IMPORT_BLOCKLIST" -> {
                try {
                    String fileName = String.valueOf(req.getPayload().getOrDefault("fileName", "sample_blocklist.txt"));
                    int imported = server.getDomainFilter().getBlocklistManager()
                            .importFromFile(Path.of("data"), Path.of("data").resolve(fileName));
                    ResponseMessage r = new ResponseMessage();
                    r.setRequestId(reqId);
                    r.setStatus("SUCCESS");
                    r.setData(Map.of("importedCount", imported));
                    yield r;
                } catch (Exception e) {
                    yield ResponseMessage.error(reqId, "ERROR", "ERR_IMPORT_FAILED", e.getMessage());
                }
            }

            case "EXPORT_BLOCKLIST" -> {
                try {
                    String fileName = String.valueOf(req.getPayload().getOrDefault("fileName", "exported_blocklist.txt"));
                    server.getDomainFilter().getBlocklistManager()
                            .exportToFile(Path.of("data"), Path.of("data").resolve(fileName));
                    ResponseMessage r = new ResponseMessage();
                    r.setRequestId(reqId);
                    r.setStatus("SUCCESS");
                    r.setData(Map.of("exportedPath", "data/" + fileName));
                    yield r;
                } catch (Exception e) {
                    yield ResponseMessage.error(reqId, "ERROR", "ERR_EXPORT_FAILED", e.getMessage());
                }
            }

            case "UPDATE_CONFIG" -> {
                Map<String, Object> p = req.getPayload();
                if (p.containsKey("upstreamHost")) {
                    server.getDnsForwarder().setUpstreamHost(String.valueOf(p.get("upstreamHost")));
                }
                if (p.containsKey("upstreamPort")) {
                    server.getDnsForwarder().setUpstreamPort(Integer.parseInt(String.valueOf(p.get("upstreamPort"))));
                }
                if (p.containsKey("udpTimeoutMs")) {
                    server.getDnsForwarder().setTimeoutMs(Integer.parseInt(String.valueOf(p.get("udpTimeoutMs"))));
                }
                if (p.containsKey("udpRetries")) {
                    server.getDnsForwarder().setMaxRetries(Integer.parseInt(String.valueOf(p.get("udpRetries"))));
                }
                if (p.containsKey("cacheEnabled")) {
                    server.getDnsCache().setEnabled(Boolean.parseBoolean(String.valueOf(p.get("cacheEnabled"))));
                }
                if (p.containsKey("cacheMaxEntries")) {
                    server.getDnsCache().setMaxEntries(Integer.parseInt(String.valueOf(p.get("cacheMaxEntries"))));
                }
                if (p.containsKey("filteringEnabled")) {
                    server.getDomainFilter().setFilteringEnabled(Boolean.parseBoolean(String.valueOf(p.get("filteringEnabled"))));
                }
                if (p.containsKey("policyMode")) {
                    server.getDomainFilter().setPolicyMode(
                            DomainFilter.PolicyMode.valueOf(String.valueOf(p.get("policyMode"))));
                }
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of(
                        "upstreamHost", server.getDnsForwarder().getUpstreamHost(),
                        "upstreamPort", server.getDnsForwarder().getUpstreamPort(),
                        "udpTimeoutMs", server.getDnsForwarder().getTimeoutMs(),
                        "udpRetries", server.getDnsForwarder().getMaxRetries(),
                        "cacheEnabled", server.getDnsCache().isEnabled(),
                        "cacheMaxEntries", server.getDnsCache().getMaxEntries(),
                        "filteringEnabled", server.getDomainFilter().isFilteringEnabled(),
                        "policyMode", server.getDomainFilter().getPolicyMode().name()
                ));
                yield r;
            }

            case "GET_HISTORY" -> {
                try {
                    String search = req.getPayload() != null ? (String) req.getPayload().get("search") : null;
                    String statusFilter = req.getPayload() != null ? (String) req.getPayload().get("status") : null;
                    int limit = req.getPayload() != null && req.getPayload().containsKey("limit")
                            ? Integer.parseInt(String.valueOf(req.getPayload().get("limit"))) : 100;
                    int offset = req.getPayload() != null && req.getPayload().containsKey("offset")
                            ? Integer.parseInt(String.valueOf(req.getPayload().get("offset"))) : 0;

                    List<Map<String, Object>> rows = server.getQueryRepository().fetchHistory(search, statusFilter, limit, offset);
                    ResponseMessage r = new ResponseMessage();
                    r.setRequestId(reqId);
                    r.setStatus("SUCCESS");
                    r.setData(Map.of("history", rows));
                    yield r;
                } catch (Exception e) {
                    yield ResponseMessage.error(reqId, "ERROR", "ERR_DB_QUERY", "Failed to load query history");
                }
            }

            case "GET_TRACE" -> {
                List<ProcessingEvent> trace = server.getEventPublisher().getEventsForRequest(req.getDomain());
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("events", trace));
                yield r;
            }

            case "GET_CLIENTS" -> {
                ResponseMessage r = new ResponseMessage();
                r.setRequestId(reqId);
                r.setStatus("SUCCESS");
                r.setData(Map.of("clients", server.getConnectedClientsSnapshot()));
                yield r;
            }

            case "TEST_UPSTREAM" -> {
                try {
                    var res = server.getDnsForwarder().forward("example.com", "A");
                    ResponseMessage r = new ResponseMessage();
                    r.setRequestId(reqId);
                    r.setStatus("SUCCESS");
                    r.setData(Map.of(
                            "upstreamServer", res.upstreamServer(),
                            "rttMs", res.rttMs(),
                            "rcode", res.parsedResponse().rcodeName()
                    ));
                    yield r;
                } catch (Exception e) {
                    yield ResponseMessage.error(reqId, "UPSTREAM_FAILURE", "ERR_UPSTREAM_TEST", e.getMessage());
                }
            }

            default -> ResponseMessage.error(reqId, "INVALID_REQUEST", "ERR_UNKNOWN_COMMAND", "Unknown command: " + cmd);
        };
    }
}
