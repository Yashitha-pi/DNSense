package com.dnsense.client;

import com.dnsense.protocol.DnsRecordInfo;
import com.dnsense.protocol.ResponseMessage;

import java.util.Scanner;

public class CliClientMain {
    public static void main(String[] args) {
        String host = args.length > 0 ? args[0] : "127.0.0.1";
        int port = args.length > 1 ? Integer.parseInt(args[1]) : 53530;

        System.out.println("=== DNSense Interactive TCP CLI Client ===");
        System.out.println("Connecting to " + host + ":" + port + " ...");

        try (DNSClient client = new DNSClient(host, port);
             Scanner scanner = new Scanner(System.in)) {
            client.connect();
            System.out.println("Connected! Type '<domain> [A|AAAA]' or 'exit' to quit.");

            while (true) {
                System.out.print("dnsense> ");
                if (!scanner.hasNextLine()) break;
                String line = scanner.nextLine().trim();
                if (line.equalsIgnoreCase("exit") || line.equalsIgnoreCase("quit")) break;
                if (line.isEmpty()) continue;

                String[] parts = line.split("\\s+");
                String domain = parts[0];
                String type = parts.length > 1 ? parts[1].toUpperCase() : "A";

                ResponseMessage resp = client.lookup(domain, type);
                System.out.printf("[%s] Status=%s | Security=%s | Cache=%s | Time=%dms%n",
                        resp.getRequestId(), resp.getStatus(), resp.getSecurityDecision(),
                        resp.getCacheStatus(), resp.getProcessingTimeMs());

                if (resp.getErrorMessage() != null) {
                    System.out.println("  Reason: " + resp.getErrorMessage());
                }
                for (DnsRecordInfo rec : resp.getRecords()) {
                    System.out.printf("  -> %s  %s  %s  (TTL: %ds)%n",
                            rec.getName(), rec.getType(), rec.getAddress(), rec.getTtl());
                }
            }
        } catch (Exception e) {
            System.err.println("Client error: " + e.getMessage());
        }
    }
}
