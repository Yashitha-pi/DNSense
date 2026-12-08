package com.dnsense.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

public class DatabaseManager implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(DatabaseManager.class);
    private final String jdbcUrl;
    private Connection connection;

    public DatabaseManager(String dbFilePath) throws SQLException {
        File dbFile = new File(dbFilePath);
        if (dbFile.getParentFile() != null) {
            dbFile.getParentFile().mkdirs();
        }
        this.jdbcUrl = "jdbc:sqlite:" + dbFilePath;
        this.connection = DriverManager.getConnection(jdbcUrl);
        initializeSchema();
    }

    public synchronized Connection getConnection() throws SQLException {
        if (connection == null || connection.isClosed()) {
            connection = DriverManager.getConnection(jdbcUrl);
        }
        return connection;
    }

    private void initializeSchema() throws SQLException {
        try (Statement stmt = getConnection().createStatement()) {
            stmt.execute("PRAGMA journal_mode=WAL;");
            stmt.execute("PRAGMA synchronous=NORMAL;");

            stmt.execute("""
                CREATE TABLE IF NOT EXISTS security_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    rule_type TEXT NOT NULL CHECK(rule_type IN ('BLOCK', 'ALLOW')),
                    source TEXT NOT NULL DEFAULT 'LOCAL_ADMIN',
                    created_at TEXT NOT NULL,
                    UNIQUE(domain, rule_type)
                );
            """);

            stmt.execute("""
                CREATE TABLE IF NOT EXISTS query_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    security_decision TEXT NOT NULL,
                    cache_status TEXT NOT NULL,
                    status TEXT NOT NULL,
                    records_summary TEXT,
                    upstream_resolver TEXT,
                    response_time_ms INTEGER NOT NULL
                );
            """);

            stmt.execute("""
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """);

            stmt.execute("CREATE INDEX IF NOT EXISTS idx_history_timestamp ON query_history(timestamp DESC);");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_history_domain ON query_history(domain);");
            log.info("SQLite database initialized at {}", jdbcUrl);
        }
    }

    @Override
    public synchronized void close() {
        if (connection != null) {
            try {
                connection.close();
                log.info("SQLite database connection closed cleanly.");
            } catch (SQLException e) {
                log.warn("Error closing SQLite connection: {}", e.getMessage());
            }
        }
    }
}
