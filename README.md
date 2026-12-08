# DNSense — Policy-Based DNS Security Gateway with Intelligent Caching and Real-Time Network Monitoring

DNSense is a Java 17 TCP client–server DNS security gateway, caching resolver, and real-time network monitoring desktop suite built for Computer Networks socket programming and cybersecurity coursework.

> **Educational Prototype Notice:** DNSense is designed as an educational network programming and security engineering system rather than a production-hardened public DNS resolver. Standard upstream forwarding uses unencrypted UDP port 53.

---

## 1. System Architecture & Diagrams

### Overall System Architecture
```
+-----------------------------------------------------------------------+
|                       JavaFX Desktop Monitor                          |
|  [Left: 18-Stage Pipeline]  [Center: Stage Inspector]  [Right: Info]  |
+-----------------------------------+-----------------------------------+
                                    | TCP Socket (Framed NDJSON)
                                    v
+-----------------------------------------------------------------------+
|                     DNSense TCP Server (ServerSocket)                 |
|  +-----------------------+     +-----------------------------------+  |
|  | Bounded ExecutorPool  | --> |       ClientHandler Workers       |  |
|  +-----------------------+     +-----------------+-----------------+  |
|                                                  |                    |
|                                                  v                    |
|  +-----------------------------------------------------------------+  |
|  |                 18-Stage Deterministic DNS Pipeline             |  |
|  |  [1. Validation] -> [2. Policy Filter] -> [3. LRU TTL Cache]    |  |
|  |         |                                        | (Miss)       |  |
|  |         v                                        v              |  |
|  |  [SQLite Audit DB] <--- [EventPublisher] <--- [UDP Forwarder]   |  |
|  +-------------------------------------------------+---------------+  |
+----------------------------------------------------|------------------+
                                                     | UDP Port 53
                                                     v
                                      Upstream DNS (1.1.1.1 / 8.8.8.8)
```

### TCP Socket Communication Flow
```
     DNSense Server                                    TCP Client
     --------------                                    ----------
  1. new ServerSocket()     [socket()]
  2. bind(127.0.0.1:53530)  [bind()]
  3. listen(backlog=50)     [listen()]
  4. accept() (blocks) <-------------------------- 1. new Socket() + connect()
  5. Dispatch ClientHandler
  6. readLineBounded() <-------------------------- 2. writeFramedMessage(LOOKUP)
  7. Run 18-Stage Pipeline
     (Emits live EVENT frames) ------------------> 3. Live Timeline Updates
  8. writeFramedMessage() -----------------------> 4. Receive ResponseMessage
  9. Loop / Close cleanly <----------------------- 5. socket.close()
```

### DNS Request Processing Pipeline (18 Observable Stages)
```
[1. Client Connected] -> [2. TCP Request Received] -> [3. Request Parsed]
 -> [4. Domain Validation] -> [5. Security Policy Check] -> [6. Blocklist Check]
 -> [7. Allowlist Check] --(BLOCKED)--> [8..15 SKIPPED] -> [16. Query Logging]
                         --(ALLOWED)--> [8. Cache Lookup] -> [9. Hit or Miss]
                                              |--(HIT)---> [10..15 SKIPPED]
                                              |--(MISS)--> [10. UDP Forward]
                                                        -> [11. Wait Upstream]
                                                        -> [12. Response Recv]
                                                        -> [13. Validate TxID]
                                                        -> [14. Extract Records]
                                                        -> [15. Cache Storage]
 -> [16. SQLite Logging] -> [17. TCP Response Sent] -> [18. Request Completed]
```

---

## 2. Project Structure & Module Overview

- `com.dnsense.server.DNSServer` — Manages `ServerSocket` binding, `accept()` loop, bounded `ThreadPoolExecutor`, and graceful shutdown.
- `com.dnsense.server.ClientHandler` — Per-client TCP worker reading framed NDJSON requests and dispatching lookups, admin commands, and live event streams.
- `com.dnsense.server.DnsPipelineProcessor` — Executes the 18-stage lookup workflow and publishes structured `ProcessingEvent` telemetry.
- `com.dnsense.protocol.MessageCodec` — Bounded newline-delimited JSON framing (`readLineBounded`) preventing partial reads and oversized frame attacks.
- `com.dnsense.dns.DNSForwarder` — Uses `DatagramSocket` + `DatagramPacket` with `dnsjava` wire encoding, randomized 16-bit transaction IDs, timeouts, and bounded retries.
- `com.dnsense.security.DomainFilter` — Label-boundary domain normalization (`IDN.toASCII`) and policy precedence (`ALLOWLIST_OVERRIDES_BLOCKLIST`, `BLOCKLIST_OVERRIDES_ALLOWLIST`, `DENY_BY_DEFAULT`).
- `com.dnsense.cache.DNSCache` & `CacheManager` — Thread-safe LRU cache with monotonic `System.nanoTime()` TTL expiration, background cleanup, and single-flight query deduplication.
- `com.dnsense.database.DatabaseManager` & `QueryRepository` — SQLite JDBC persistence with WAL mode and parameterized queries.
- `com.dnsense.ui.MainApplication` — Dark cybersecurity JavaFX monitoring interface featuring the 3-panel live pipeline inspector.

---

## 3. Build, Execution, and Packaging Instructions

### Prerequisites
- **Java 17+** (JDK 17 or JDK 21 recommended)
- **Apache Maven 3.8+**

### Compile & Run Automated JUnit 5 Tests
```bash
cd DNSense
mvn test
```

### Run Integrated Server + JavaFX Desktop Monitor
```bash
mvn clean javafx:run
```

### Run Headless Server & Multiple CLI Clients (Multi-Terminal Demo)
**Terminal 1 (Start TCP Server):**
```bash
mvn compile exec:java -Dexec.mainClass="com.dnsense.Main" -Dexec.args="--server"
```
**Terminal 2 (Start CLI Client #1):**
```bash
mvn compile exec:java -Dexec.mainClass="com.dnsense.Main" -Dexec.args="--client 127.0.0.1 53530"
```
**Terminal 3 (Start CLI Client #2):**
```bash
mvn compile exec:java -Dexec.mainClass="com.dnsense.Main" -Dexec.args="--client 127.0.0.1 53530"
```

### Package as Runnable JAR
```bash
mvn clean package
java -jar target/dnsense-1.0.0.jar --server
```


mvn clean compile exec:java "-Dexec.mainClass=com.dnsense.Main"


Shows Exactly What Apps Are Doing Behind Your Back: Many apps and smart devices silently send data to third-party servers in the background; DNSense's simple dashboard and query history let a regular person see which domains their devices are contacting and block anything unwanted.