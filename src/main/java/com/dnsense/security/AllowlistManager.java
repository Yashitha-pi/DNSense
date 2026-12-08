package com.dnsense.security;

import com.dnsense.database.QueryRepository;

import java.sql.SQLException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class AllowlistManager {
    private final Set<String> allowedDomains = ConcurrentHashMap.newKeySet();
    private final QueryRepository repository;

    public AllowlistManager(QueryRepository repository) {
        this.repository = repository;
        loadFromDatabase();
    }

    public void loadFromDatabase() {
        if (repository == null) return;
        try {
            for (var rule : repository.loadRules("ALLOW")) {
                allowedDomains.add(DomainValidator.normalize(rule.get("domain")));
            }
        } catch (SQLException ignored) {}
    }

    public boolean addDomain(String rawDomain, String source) {
        String norm = DomainValidator.normalize(rawDomain);
        if (!DomainValidator.isValidDomain(norm)) {
            return false;
        }
        boolean added = allowedDomains.add(norm);
        if (added && repository != null) {
            try {
                repository.saveRule(norm, "ALLOW", source != null ? source : "LOCAL_POLICY");
            } catch (SQLException ignored) {}
        }
        return added;
    }

    public boolean removeDomain(String rawDomain) {
        String norm = DomainValidator.normalize(rawDomain);
        boolean removed = allowedDomains.remove(norm);
        if (removed && repository != null) {
            try {
                repository.deleteRule(norm, "ALLOW");
            } catch (SQLException ignored) {}
        }
        return removed;
    }

    public String findMatchingRule(String domain) {
        String norm = DomainValidator.normalize(domain);
        for (String rule : allowedDomains) {
            if (DomainValidator.matchesDomainOrSubdomain(norm, rule)) {
                return rule;
            }
        }
        return null;
    }

    public List<String> getAllDomains() {
        return allowedDomains.stream().sorted().toList();
    }
}
