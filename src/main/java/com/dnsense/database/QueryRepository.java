package com.dnsense.database;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class QueryRepository {
    private final DatabaseManager dbManager;

    public QueryRepository(DatabaseManager dbManager) {
        this.dbManager = dbManager;
    }

    public synchronized void insertHistory(String requestId, String timestamp, String clientIp,
                                           String domain, String recordType, String securityDecision,
                                           String cacheStatus, String status, String recordsSummary,
                                           String upstreamResolver, long responseTimeMs) throws SQLException {
        String sql = """
            INSERT INTO query_history
            (request_id, timestamp, client_ip, domain, record_type, security_decision, cache_status, status, records_summary, upstream_resolver, response_time_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, requestId);
            ps.setString(2, timestamp);
            ps.setString(3, clientIp);
            ps.setString(4, domain);
            ps.setString(5, recordType);
            ps.setString(6, securityDecision);
            ps.setString(7, cacheStatus);
            ps.setString(8, status);
            ps.setString(9, recordsSummary);
            ps.setString(10, upstreamResolver);
            ps.setLong(11, responseTimeMs);
            ps.executeUpdate();
        }
    }

    public synchronized List<Map<String, Object>> fetchHistory(String searchDomain, String statusFilter, int limit, int offset) throws SQLException {
        StringBuilder sb = new StringBuilder("SELECT * FROM query_history WHERE 1=1 ");
        List<Object> params = new ArrayList<>();

        if (searchDomain != null && !searchDomain.isBlank()) {
            sb.append("AND (domain LIKE ? OR request_id LIKE ? OR client_ip LIKE ?) ");
            String pattern = "%" + searchDomain.trim() + "%";
            params.add(pattern);
            params.add(pattern);
            params.add(pattern);
        }
        if (statusFilter != null && !statusFilter.isBlank() && !"ALL".equalsIgnoreCase(statusFilter)) {
            sb.append("AND status = ? ");
            params.add(statusFilter.trim().toUpperCase());
        }
        sb.append("ORDER BY id DESC LIMIT ? OFFSET ?");
        params.add(Math.min(Math.max(1, limit), 500));
        params.add(Math.max(0, offset));

        List<Map<String, Object>> results = new ArrayList<>();
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sb.toString())) {
            for (int i = 0; i < params.size(); i++) {
                ps.setObject(i + 1, params.get(i));
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getLong("id"));
                    row.put("requestId", rs.getString("request_id"));
                    row.put("timestamp", rs.getString("timestamp"));
                    row.put("clientIp", rs.getString("client_ip"));
                    row.put("domain", rs.getString("domain"));
                    row.put("recordType", rs.getString("record_type"));
                    row.put("securityDecision", rs.getString("security_decision"));
                    row.put("cacheStatus", rs.getString("cache_status"));
                    row.put("status", rs.getString("status"));
                    row.put("recordsSummary", rs.getString("records_summary"));
                    row.put("upstreamResolver", rs.getString("upstream_resolver"));
                    row.put("responseTimeMs", rs.getLong("response_time_ms"));
                    results.add(row);
                }
            }
        }
        return results;
    }

    public synchronized void saveRule(String domain, String ruleType, String source) throws SQLException {
        String sql = "INSERT OR IGNORE INTO security_rules (domain, rule_type, source, created_at) VALUES (?, ?, ?, ?)";
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, domain);
            ps.setString(2, ruleType);
            ps.setString(3, source);
            ps.setString(4, Instant.now().toString());
            ps.executeUpdate();
        }
    }

    public synchronized void deleteRule(String domain, String ruleType) throws SQLException {
        String sql = "DELETE FROM security_rules WHERE domain = ? AND rule_type = ?";
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, domain);
            ps.setString(2, ruleType);
            ps.executeUpdate();
        }
    }

    public synchronized List<Map<String, String>> loadRules(String ruleType) throws SQLException {
        String sql = "SELECT domain, source, created_at FROM security_rules WHERE rule_type = ? ORDER BY domain ASC";
        List<Map<String, String>> rules = new ArrayList<>();
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ruleType);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, String> item = new LinkedHashMap<>();
                    item.put("domain", rs.getString("domain"));
                    item.put("source", rs.getString("source"));
                    item.put("createdAt", rs.getString("created_at"));
                    rules.add(item);
                }
            }
        }
        return rules;
    }

    public synchronized void saveSetting(String key, String value) throws SQLException {
        String sql = "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value";
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, key);
            ps.setString(2, value);
            ps.executeUpdate();
        }
    }

    public synchronized Map<String, String> loadSettings() throws SQLException {
        Map<String, String> map = new LinkedHashMap<>();
        Connection conn = dbManager.getConnection();
        try (PreparedStatement ps = conn.prepareStatement("SELECT key, value FROM settings");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                map.put(rs.getString("key"), rs.getString("value"));
            }
        }
        return map;
    }
}
