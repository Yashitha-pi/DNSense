package com.dnsense.dns;

import org.xbill.DNS.Rcode;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public class DNSForwarder {
    private static final int MAX_UDP_DNS_PACKET_SIZE = 4096;

    private final DNSQueryBuilder queryBuilder = new DNSQueryBuilder();
    private final DNSResponseParser responseParser = new DNSResponseParser();

    private final AtomicReference<String> upstreamHost;
    private final AtomicInteger upstreamPort;
    private final AtomicInteger timeoutMs;
    private final AtomicInteger maxRetries;

    public DNSForwarder(String upstreamHost, int upstreamPort, int timeoutMs, int maxRetries) {
        this.upstreamHost = new AtomicReference<>(upstreamHost);
        this.upstreamPort = new AtomicInteger(upstreamPort);
        this.timeoutMs = new AtomicInteger(timeoutMs);
        this.maxRetries = new AtomicInteger(maxRetries);
    }

    public record ForwardResult(
            DNSResponseParser.ParsedResponse parsedResponse,
            String upstreamServer,
            int transactionId,
            int attemptsUsed,
            long rttMs,
            String sentTimestamp,
            String receivedTimestamp
    ) {}

    public ForwardResult forward(String normalizedDomain, String recordType) throws Exception {
        DNSQueryBuilder.BuiltQuery built = queryBuilder.buildQuery(normalizedDomain, recordType);
        String host = upstreamHost.get();
        int port = upstreamPort.get();
        InetAddress serverAddr = InetAddress.getByName(host);

        int retries = Math.max(0, maxRetries.get());
        int timeout = Math.max(200, timeoutMs.get());

        IOException lastException = null;
        for (int attempt = 1; attempt <= retries + 1; attempt++) {
            String sentTs = Instant.now().toString();
            long startNano = System.nanoTime();
            try (DatagramSocket udpSocket = new DatagramSocket()) {
                udpSocket.setSoTimeout(timeout);
                DatagramPacket requestPacket = new DatagramPacket(
                        built.wireBytes(), built.wireBytes().length, serverAddr, port
                );
                udpSocket.send(requestPacket);

                byte[] recvBuffer = new byte[MAX_UDP_DNS_PACKET_SIZE];
                DatagramPacket responsePacket = new DatagramPacket(recvBuffer, recvBuffer.length);
                udpSocket.receive(responsePacket);

                if (!responsePacket.getAddress().equals(serverAddr)) {
                    throw new IOException("Unexpected UDP source IP: " + responsePacket.getAddress().getHostAddress());
                }

                long rttMs = (System.nanoTime() - startNano) / 1_000_000L;
                String recvTs = Instant.now().toString();

                DNSResponseParser.ParsedResponse parsed = responseParser.parseAndValidate(
                        responsePacket.getData(),
                        responsePacket.getLength(),
                        built.transactionId(),
                        built.fqdn(),
                        built.dnsType()
                );

                if (parsed.rcode() != Rcode.NOERROR && parsed.rcode() != Rcode.NXDOMAIN) {
                    throw new IOException("Upstream DNS returned error RCODE: " + parsed.rcodeName());
                }

                return new ForwardResult(
                        parsed,
                        host + ":" + port,
                        built.transactionId(),
                        attempt,
                        rttMs,
                        sentTs,
                        recvTs
                );
            } catch (SocketTimeoutException e) {
                lastException = new IOException("Upstream UDP query timed out after " + timeout + "ms (attempt " + attempt + ")", e);
            } catch (IOException e) {
                lastException = e;
            }
        }
        throw lastException != null ? lastException : new IOException("Upstream DNS forwarding failed");
    }

    public String getUpstreamHost() { return upstreamHost.get(); }
    public void setUpstreamHost(String host) { this.upstreamHost.set(host); }
    public int getUpstreamPort() { return upstreamPort.get(); }
    public void setUpstreamPort(int port) { this.upstreamPort.set(port); }
    public int getTimeoutMs() { return timeoutMs.get(); }
    public void setTimeoutMs(int ms) { this.timeoutMs.set(ms); }
    public int getMaxRetries() { return maxRetries.get(); }
    public void setMaxRetries(int retries) { this.maxRetries.set(retries); }
}
