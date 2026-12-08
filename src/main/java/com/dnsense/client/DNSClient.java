package com.dnsense.client;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import com.dnsense.monitoring.ProcessingEvent;
import com.dnsense.protocol.MessageCodec;
import com.dnsense.protocol.RequestMessage;
import com.dnsense.protocol.ResponseMessage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

public class DNSClient implements AutoCloseable {
    private static final int MAX_FRAME_BYTES = 262144;
    private static final ObjectMapper MAPPER = new ObjectMapper().registerModule(new JavaTimeModule());

    private final String host;
    private final int port;
    private Socket socket;
    private OutputStream out;
    private Thread readerThread;
    private final AtomicBoolean connected = new AtomicBoolean(false);

    private final ConcurrentHashMap<String, CompletableFuture<ResponseMessage>> pendingResponses = new ConcurrentHashMap<>();
    private final List<Consumer<ProcessingEvent>> eventListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<Boolean>> connectionStateListeners = new CopyOnWriteArrayList<>();

    public DNSClient(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public synchronized void connect() throws IOException {
        if (connected.get()) return;
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host, port), 5000);
        this.socket = s;
        this.out = s.getOutputStream();
        this.connected.set(true);
        notifyConnectionState(true);

        this.readerThread = new Thread(this::readLoop, "dnsense-client-reader");
        this.readerThread.setDaemon(true);
        this.readerThread.start();
    }

    private void readLoop() {
        try (InputStream in = socket.getInputStream()) {
            while (connected.get() && !socket.isClosed()) {
                String line = MessageCodec.readLineBounded(in, MAX_FRAME_BYTES);
                if (line == null) {
                    break;
                }
                if (line.isBlank()) continue;

                JsonNode root = MAPPER.readTree(line);
                String msgType = root.has("messageType") ? root.get("messageType").asText() : "RESPONSE";
                if ("EVENT".equals(msgType)) {
                    ProcessingEvent event = MAPPER.treeToValue(root, ProcessingEvent.class);
                    for (Consumer<ProcessingEvent> listener : eventListeners) {
                        listener.accept(event);
                    }
                } else {
                    ResponseMessage resp = MAPPER.treeToValue(root, ResponseMessage.class);
                    CompletableFuture<ResponseMessage> future = pendingResponses.remove(resp.getRequestId());
                    if (future != null) {
                        future.complete(resp);
                    }
                }
            }
        } catch (Exception e) {
            // Disconnected
        } finally {
            connected.set(false);
            notifyConnectionState(false);
            pendingResponses.forEach((id, f) -> f.completeExceptionally(new IOException("Connection to DNSense server closed")));
            pendingResponses.clear();
        }
    }

    public ResponseMessage sendCommand(String command, String domain, String recordType, Map<String, Object> payload) throws Exception {
        if (!connected.get()) {
            connect();
        }
        String reqId = "REQ-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        RequestMessage req = new RequestMessage(reqId, command, domain, recordType);
        if (payload != null) {
            req.setPayload(payload);
        }

        CompletableFuture<ResponseMessage> future = new CompletableFuture<>();
        pendingResponses.put(reqId, future);
        try {
            MessageCodec.writeFramedMessage(out, req);
            return future.get(10, TimeUnit.SECONDS);
        } catch (Exception e) {
            pendingResponses.remove(reqId);
            throw e;
        }
    }

    public ResponseMessage lookup(String domain, String recordType) throws Exception {
        return sendCommand("LOOKUP", domain, recordType, null);
    }

    public void subscribeToLiveEvents() throws Exception {
        sendCommand("SUBSCRIBE_EVENTS", null, null, null);
    }

    public void addEventListener(Consumer<ProcessingEvent> listener) {
        eventListeners.add(listener);
    }

    public void addConnectionStateListener(Consumer<Boolean> listener) {
        connectionStateListeners.add(listener);
    }

    private void notifyConnectionState(boolean isConnected) {
        for (Consumer<Boolean> l : connectionStateListeners) {
            l.accept(isConnected);
        }
    }

    public boolean isConnected() { return connected.get(); }
    public String getHost() { return host; }
    public int getPort() { return port; }

    @Override
    public void close() {
        connected.set(false);
        try {
            if (socket != null && !socket.isClosed()) {
                socket.close();
            }
        } catch (IOException ignored) {}
    }
}
