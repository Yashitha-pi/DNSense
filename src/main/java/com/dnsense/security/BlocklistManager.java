package com.dnsense.security;

import com.dnsense.database.QueryRepository;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class BlocklistManager {
    private final Set<String> blockedDomains = ConcurrentHashMap.newKeySet();
    private final QueryRepository repository;

    public BlocklistManager(QueryRepository repository) {
        this.repository = repository;
        loadFromDatabase();
    }

    public void loadFromDatabase() {
        if (repository == null) return;
        try {
            for (var rule : repository.loadRules("BLOCK")) {
                blockedDomains.add(DomainValidator.normalize(rule.get("domain")));
            }
        } catch (SQLException ignored) {}
    }

    public boolean addDomain(String rawDomain, String source) {
        String norm = DomainValidator.normalize(rawDomain);
        if (!DomainValidator.isValidDomain(norm)) {
            return false;
        }
        boolean added = blockedDomains.add(norm);
        if (added && repository != null) {
            try {
                repository.saveRule(norm, "BLOCK", source != null ? source : "LOCAL_POLICY");
            } catch (SQLException ignored) {}
        }
        return added;
    }

    public boolean removeDomain(String rawDomain) {
        String norm = DomainValidator.normalize(rawDomain);
        boolean removed = blockedDomains.remove(norm);
        if (removed && repository != null) {
            try {
                repository.deleteRule(norm, "BLOCK");
            } catch (SQLException ignored) {}
        }
        return removed;
    }

    public String findMatchingRule(String domain) {
        String norm = DomainValidator.normalize(domain);
        for (String rule : blockedDomains) {
            if (DomainValidator.matchesDomainOrSubdomain(norm, rule)) {
                return rule;
            }
        }
        return null;
    }

    public List<String> getAllDomains() {
        return blockedDomains.stream().sorted().toList();
    }

    public int importFromFile(Path baseDir, Path requestedFile) throws IOException {
        Path normalizedBase = baseDir.toAbsolutePath().normalize();
        Path normalizedTarget = requestedFile.toAbsolutePath().normalize();
        if (!normalizedTarget.startsWith(normalizedBase)) {
            throw new SecurityException("Path traversal blocked: import file must reside within " + normalizedBase);
        }
        int count = 0;
        try (BufferedReader reader = Files.newBufferedReader(normalizedTarget, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String clean = line.trim();
                if (clean.isEmpty() || clean.startsWith("#")) continue;
                if (clean.startsWith("0.0.0.0 ") || clean.startsWith("127.0.0.1 ")) {
                    String[] parts = clean.split("\\s+");
                    if (parts.length >= 2) clean = parts[1];
                }
                if (addDomain(clean, "LOCAL_FILE_IMPORT")) {
                    count++;
                }
            }
        }
        return count;
    }

    public void exportToFile(Path baseDir, Path requestedFile) throws IOException {
        Path normalizedBase = baseDir.toAbsolutePath().normalize();
        Path normalizedTarget = requestedFile.toAbsolutePath().normalize();
        if (!normalizedTarget.startsWith(normalizedBase)) {
            throw new SecurityException("Path traversal blocked: export file must reside within " + normalizedBase);
        }
        Files.createDirectories(normalizedTarget.getParent());
        try (BufferedWriter writer = Files.newBufferedWriter(normalizedTarget, StandardCharsets.UTF_8)) {
            writer.write("# DNSense Exported Local Blocklist\n");
            for (String domain : getAllDomains()) {
                writer.write(domain + "\n");
            }
        }
    }
}
