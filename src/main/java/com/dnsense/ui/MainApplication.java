package com.dnsense.ui;

import com.dnsense.client.DNSClient;
import com.dnsense.monitoring.ProcessingEvent;
import com.dnsense.protocol.DnsRecordInfo;
import com.dnsense.protocol.ResponseMessage;
import com.dnsense.server.DNSServer;
import com.dnsense.server.ServerConfig;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class MainApplication extends Application {
    private static DNSServer embeddedServer;
    private DNSClient tcpClient;
    private final ScheduledExecutorService uiPoller = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "dnsense-ui-poller");
        t.setDaemon(true);
        return t;
    });

    private final Map<String, List<ProcessingEvent>> requestEventsMap = new ConcurrentHashMap<>();
    private final Map<String, ResponseMessage> requestResponsesMap = new ConcurrentHashMap<>();
    private final ObservableList<String> recentRequestIds = FXCollections.observableArrayList();
    private String selectedRequestId;
    private ProcessingEvent selectedStageEvent;

    private StackPane contentArea;
    private final Map<String, VBox> pages = new LinkedHashMap<>();
    private final Map<String, Button> navButtons = new LinkedHashMap<>();
    private Label connectionBadge;

    private ComboBox<String> requestSelector;
    private VBox timelineBox;
    private VBox stageInspectorBox;
    private VBox summaryInfoBox;
    private Label overallStatusBanner;

    private Label lblTotalReq, lblSuccessReq, lblBlockedReq, lblFailedReq;
    private Label lblCacheHits, lblCacheMisses, lblHitRate, lblAvgLatency;
    private PieChart securityPieChart;
    private PieChart cachePieChart;
    private BarChart<String, Number> statsBarChart;
    private TableView<Map<String, Object>> recentTable;

    private TextField txtLookupDomain;
    private ComboBox<String> cmbLookupType;
    private TextArea txtLookupOutput;

    private ListView<String> blocklistView;
    private ListView<String> allowlistView;
    private CheckBox chkFilteringEnabled;
    private ComboBox<String> cmbPolicyMode;

    private TableView<Map<String, Object>> cacheTable;
    private CheckBox chkCacheEnabled;
    private TextField txtCacheMax;

    private TableView<Map<String, Object>> historyTable;
    private TextField txtHistorySearch;
    private TableView<Map<String, Object>> clientsTable;
    private TextArea txtLogsArea;

    private TextField txtUpstreamHost, txtUpstreamPort, txtUdpTimeout, txtUdpRetries;

    public static void setEmbeddedServer(DNSServer server) {
        embeddedServer = server;
    }

    @Override
    public void start(Stage primaryStage) {
        ServerConfig cfg = ServerConfig.loadDefault();
        tcpClient = new DNSClient(cfg.getBindAddress(), embeddedServer != null ? embeddedServer.getLocalPort() : cfg.getPort());

        BorderPane root = new BorderPane();
        root.setLeft(buildSidebar());
        root.setTop(buildTopBar());

        contentArea = new StackPane();
        contentArea.setPadding(new Insets(16));
        root.setCenter(contentArea);

        buildAllPages();
        switchPage("Live DNS Monitor");

        Scene scene = new Scene(root, 1380, 860);
        scene.getStylesheets().add(getClass().getResource("/styles/dnsense.css").toExternalForm());

        primaryStage.setTitle("DNSense — Policy-Based DNS Security Gateway & Network Monitor");
        primaryStage.setScene(scene);
        primaryStage.show();

        connectToServer();
        uiPoller.scheduleAtFixedRate(this::refreshActiveData, 2, 3, TimeUnit.SECONDS);
    }

    private void connectToServer() {
        tcpClient.addConnectionStateListener(connected -> Platform.runLater(() -> {
            if (connected) {
                connectionBadge.setText("TCP CONNECTED (" + tcpClient.getHost() + ":" + tcpClient.getPort() + ")");
                connectionBadge.getStyleClass().setAll("badge-success");
            } else {
                connectionBadge.setText("DISCONNECTED — RETRYING");
                connectionBadge.getStyleClass().setAll("badge-blocked");
            }
        }));

        tcpClient.addEventListener(event -> Platform.runLater(() -> onIncomingPipelineEvent(event)));

        new Thread(() -> {
            try {
                tcpClient.connect();
                tcpClient.subscribeToLiveEvents();
                Platform.runLater(this::refreshActiveData);
            } catch (Exception e) {
                Platform.runLater(() -> connectionBadge.setText("CONNECTION FAILED: " + e.getMessage()));
            }
        }, "dnsense-ui-connect").start();
    }

    private HBox buildTopBar() {
        HBox top = new HBox(14);
        top.setPadding(new Insets(10, 18, 10, 18));
        top.setAlignment(Pos.CENTER_LEFT);
        top.setStyle("-fx-background-color: #0f172a; -fx-border-color: #1e293b; -fx-border-width: 0 0 1 0;");

        Label title = new Label("DNSense Security Gateway");
        title.setStyle("-fx-font-size: 15px; -fx-font-weight: bold; -fx-text-fill: #f8fafc;");

        TextField quickDomain = new TextField();
        quickDomain.setPromptText("Quick DNS Lookup (e.g., google.com or ads.example.com)...");
        quickDomain.setPrefWidth(340);

        ComboBox<String> quickType = new ComboBox<>(FXCollections.observableArrayList("A", "AAAA"));
        quickType.setValue("A");

        Button btnQuickLookup = new Button("Resolve via TCP");
        btnQuickLookup.getStyleClass().add("action-button");
        btnQuickLookup.setOnAction(e -> {
            String d = quickDomain.getText().trim();
            if (!d.isEmpty()) {
                switchPage("Live DNS Monitor");
                executeLookupAsync(d, quickType.getValue());
            }
        });

        HBox spacer = new HBox();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        connectionBadge = new Label("CONNECTING...");
        connectionBadge.getStyleClass().add("badge-warning");

        top.getChildren().addAll(title, quickDomain, quickType, btnQuickLookup, spacer, connectionBadge);
        return top;
    }

    private VBox buildSidebar() {
        VBox sidebar = new VBox(4);
        sidebar.setPrefWidth(225);
        sidebar.getStyleClass().add("sidebar");

        Label brand = new Label("DNSense");
        brand.getStyleClass().add("brand-title");
        Label sub = new Label("TCP/UDP DNS Security Monitor");
        sub.getStyleClass().add("brand-subtitle");
        VBox header = new VBox(2, brand, sub);
        header.setPadding(new Insets(0, 0, 12, 6));
        sidebar.getChildren().add(header);

        String[] navItems = {
                "Dashboard", "Live DNS Monitor", "DNS Lookup",
                "Domain Security", "Blocklist Management", "Allowlist Management",
                "DNS Cache", "Query History", "Client Management",
                "Upstream Resolver Settings", "Network Configuration",
                "Statistics and Analytics", "Application Logs", "Settings", "About DNSense"
        };

        for (String name : navItems) {
            Button btn = new Button(name);
            btn.setMaxWidth(Double.MAX_VALUE);
            btn.getStyleClass().add("nav-button");
            btn.setOnAction(e -> switchPage(name));
            navButtons.put(name, btn);
            sidebar.getChildren().add(btn);
        }

        ScrollPane scroll = new ScrollPane(sidebar);
        scroll.setFitToWidth(true);
        scroll.setStyle("-fx-background-color: #0f172a; -fx-background: #0f172a;");
        VBox wrapper = new VBox(scroll);
        VBox.setVgrow(scroll, Priority.ALWAYS);
        return wrapper;
    }

    private void switchPage(String pageName) {
        contentArea.getChildren().clear();
        VBox page = pages.get(pageName);
        if (page != null) {
            contentArea.getChildren().add(page);
        }
        navButtons.forEach((k, btn) -> {
            btn.getStyleClass().remove("nav-button-active");
            if (k.equals(pageName)) {
                btn.getStyleClass().add("nav-button-active");
            }
        });
        refreshActiveData();
    }

    private void buildAllPages() {
        pages.put("Dashboard", buildDashboardPage());
        pages.put("Live DNS Monitor", buildLiveMonitorPage());
        pages.put("DNS Lookup", buildLookupPage());
        pages.put("Domain Security", buildSecurityPolicyPage());
        pages.put("Blocklist Management", buildBlocklistPage());
        pages.put("Allowlist Management", buildAllowlistPage());
        pages.put("DNS Cache", buildCachePage());
        pages.put("Query History", buildHistoryPage());
        pages.put("Client Management", buildClientsPage());
        pages.put("Upstream Resolver Settings", buildUpstreamSettingsPage());
        pages.put("Network Configuration", buildNetworkConfigPage());
        pages.put("Statistics and Analytics", buildAnalyticsPage());
        pages.put("Application Logs", buildLogsPage());
        pages.put("Settings", buildUpstreamSettingsPage());
        pages.put("About DNSense", buildAboutPage());
    }

    private VBox buildLiveMonitorPage() {
        VBox root = new VBox(12);

        HBox toolbar = new HBox(10);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        Label lbl = new Label("Inspect Request Trace:");
        requestSelector = new ComboBox<>(recentRequestIds);
        requestSelector.setPrefWidth(260);
        requestSelector.setPromptText("Select a Request ID...");
        requestSelector.setOnAction(e -> {
            String id = requestSelector.getValue();
            if (id != null) {
                selectedRequestId = id;
                selectedStageEvent = null;
                renderSelectedRequest();
            }
        });

        Button btnDemoNormal = new Button("Test Normal Lookup (google.com)");
        btnDemoNormal.getStyleClass().add("action-button");
        btnDemoNormal.setOnAction(e -> executeLookupAsync("google.com", "A"));

        Button btnDemoBlocked = new Button("Test Blocked Domain (ads.example.com)");
        btnDemoBlocked.getStyleClass().add("danger-button");
        btnDemoBlocked.setOnAction(e -> executeLookupAsync("ads.example.com", "A"));

        toolbar.getChildren().addAll(lbl, requestSelector, btnDemoNormal, btnDemoBlocked);

        timelineBox = new VBox(6);
        ScrollPane leftScroll = new ScrollPane(timelineBox);
        leftScroll.setFitToWidth(true);
        VBox leftPanel = new VBox(8, new Label("1. LIVE DNS PROCESSING TIMELINE"), leftScroll);
        leftPanel.getStyleClass().add("card");
        VBox.setVgrow(leftScroll, Priority.ALWAYS);

        stageInspectorBox = new VBox(8);
        stageInspectorBox.getChildren().add(new Label("Click any timeline stage on the left to inspect network packets, cache keys, and security decisions."));
        ScrollPane centerScroll = new ScrollPane(stageInspectorBox);
        centerScroll.setFitToWidth(true);
        VBox centerPanel = new VBox(8, new Label("2. DETAILED STAGE INSPECTOR"), centerScroll);
        centerPanel.getStyleClass().add("card");
        VBox.setVgrow(centerScroll, Priority.ALWAYS);

        overallStatusBanner = new Label("AWAITING REQUEST");
        overallStatusBanner.getStyleClass().add("badge-skipped");
        overallStatusBanner.setMaxWidth(Double.MAX_VALUE);
        overallStatusBanner.setAlignment(Pos.CENTER);

        summaryInfoBox = new VBox(8);
        VBox rightPanel = new VBox(10, new Label("3. LIVE REQUEST SUMMARY"), overallStatusBanner, summaryInfoBox);
        rightPanel.getStyleClass().add("card");

        SplitPane split = new SplitPane(leftPanel, centerPanel, rightPanel);
        split.setDividerPositions(0.36, 0.72);
        VBox.setVgrow(split, Priority.ALWAYS);

        root.getChildren().addAll(toolbar, split);
        return root;
    }

    private void onIncomingPipelineEvent(ProcessingEvent event) {
        String reqId = event.getRequestId();
        requestEventsMap.computeIfAbsent(reqId, k -> new ArrayList<>()).add(event);
        if (!recentRequestIds.contains(reqId)) {
            recentRequestIds.add(0, reqId);
            selectedRequestId = reqId;
            requestSelector.setValue(reqId);
        }
        if (reqId.equals(selectedRequestId)) {
            renderSelectedRequest();
        }
    }

    private void renderSelectedRequest() {
        if (selectedRequestId == null) return;
        List<ProcessingEvent> events = requestEventsMap.getOrDefault(selectedRequestId, List.of());

        timelineBox.getChildren().clear();
        for (ProcessingEvent ev : events) {
            HBox row = new HBox(8);
            row.getStyleClass().add("timeline-item");
            row.setAlignment(Pos.CENTER_LEFT);

            String icon = switch (ev.getStatus()) {
                case "SUCCESS" -> "✔";
                case "BLOCKED" -> "⛔";
                case "FAILED" -> "✖";
                case "RUNNING" -> "⟳";
                default -> "•";
            };

            Label badge = new Label(icon + " " + ev.getStatus());
            badge.getStyleClass().add(switch (ev.getStatus()) {
                case "SUCCESS" -> "badge-success";
                case "BLOCKED", "FAILED" -> "badge-blocked";
                case "RUNNING" -> "badge-warning";
                default -> "badge-skipped";
            });

            VBox textCol = new VBox(2);
            Label title = new Label(ev.getStageOrder() + ". " + ev.getStage());
            title.setStyle("-fx-font-weight: bold; -fx-text-fill: #f1f5f9;");
            Label desc = new Label(ev.getMessage());
            desc.setStyle("-fx-font-size: 11px; -fx-text-fill: #94a3b8;");
            desc.setWrapText(true);
            textCol.getChildren().addAll(title, desc);
            HBox.setHgrow(textCol, Priority.ALWAYS);

            Label dur = new Label(ev.getDurationMs() + "ms");
            dur.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748b;");

            row.getChildren().addAll(badge, textCol, dur);
            row.setOnMouseClicked(e -> {
                selectedStageEvent = ev;
                renderStageInspector(ev);
            });
            timelineBox.getChildren().add(row);
        }

        if (selectedStageEvent == null && !events.isEmpty()) {
            renderStageInspector(events.get(events.size() - 1));
        }

        ResponseMessage resp = requestResponsesMap.get(selectedRequestId);
        summaryInfoBox.getChildren().clear();
        if (resp != null) {
            String bannerText = switch (resp.getStatus()) {
                case "SUCCESS" -> "HIT".equals(resp.getCacheStatus()) ? "CACHE HIT — DNS RESOLVED" : "DNS RESOLVED";
                case "BLOCKED" -> "DOMAIN BLOCKED";
                case "UPSTREAM_FAILURE" -> "UPSTREAM FAILURE";
                default -> "INVALID REQUEST";
            };
            overallStatusBanner.setText(bannerText);
            overallStatusBanner.getStyleClass().setAll(
                    "SUCCESS".equals(resp.getStatus()) ? "badge-success" : "badge-blocked"
            );

            addKvRow(summaryInfoBox, "Request ID", resp.getRequestId());
            addKvRow(summaryInfoBox, "Domain", resp.getDomain());
            addKvRow(summaryInfoBox, "Record Type", resp.getRecordType());
            addKvRow(summaryInfoBox, "Security Decision", resp.getSecurityDecision());
            addKvRow(summaryInfoBox, "Cache Status", resp.getCacheStatus());
            addKvRow(summaryInfoBox, "Total Time", resp.getProcessingTimeMs() + " ms");
            addKvRow(summaryInfoBox, "Upstream Resolver", resp.getUpstreamResolver());

            Label recHdr = new Label("Returned DNS Records:");
            recHdr.setStyle("-fx-font-weight: bold; -fx-padding: 6 0 0 0;");
            summaryInfoBox.getChildren().add(recHdr);
            if (resp.getRecords().isEmpty()) {
                summaryInfoBox.getChildren().add(new Label("None"));
            } else {
                for (DnsRecordInfo r : resp.getRecords()) {
                    summaryInfoBox.getChildren().add(new Label("• " + r.getAddress() + " (TTL: " + r.getTtl() + "s)"));
                }
            }
        }
    }

    private void renderStageInspector(ProcessingEvent ev) {
        stageInspectorBox.getChildren().clear();
        addKvRow(stageInspectorBox, "Stage Name", ev.getStageOrder() + ". " + ev.getStage());
        addKvRow(stageInspectorBox, "Status", ev.getStatus());
        addKvRow(stageInspectorBox, "Start Time", ev.getStartTime());
        addKvRow(stageInspectorBox, "Completion Time", ev.getEndTime());
        addKvRow(stageInspectorBox, "Duration", ev.getDurationMs() + " ms");
        addKvRow(stageInspectorBox, "Summary", ev.getMessage());

        Label detTitle = new Label("Stage Telemetry & Network Parameters:");
        detTitle.setStyle("-fx-font-weight: bold; -fx-padding: 8 0 4 0;");
        stageInspectorBox.getChildren().add(detTitle);

        if (ev.getDetails() != null && !ev.getDetails().isEmpty()) {
            ev.getDetails().forEach((k, v) -> addKvRow(stageInspectorBox, k, String.valueOf(v)));
        } else {
            stageInspectorBox.getChildren().add(new Label("No additional telemetry attributes for this stage."));
        }
    }

    private void addKvRow(VBox container, String key, String value) {
        HBox line = new HBox(8);
        Label kLbl = new Label(key + ":");
        kLbl.setMinWidth(145);
        kLbl.setStyle("-fx-text-fill: #94a3b8; -fx-font-weight: bold;");
        Label vLbl = new Label(value != null ? value : "-");
        vLbl.setWrapText(true);
        vLbl.setStyle("-fx-text-fill: #f8fafc;");
        line.getChildren().addAll(kLbl, vLbl);
        container.getChildren().add(line);
    }

    @SuppressWarnings("unchecked")
    private VBox buildDashboardPage() {
        VBox root = new VBox(14);

        GridPane cardsGrid = new GridPane();
        cardsGrid.setHgap(12);
        cardsGrid.setVgap(12);

        lblTotalReq = new Label("0");
        lblSuccessReq = new Label("0");
        lblBlockedReq = new Label("0");
        lblFailedReq = new Label("0");
        lblCacheHits = new Label("0");
        lblCacheMisses = new Label("0");
        lblHitRate = new Label("0.0%");
        lblAvgLatency = new Label("0.0 ms");

        cardsGrid.add(metricCard("Total DNS Requests", lblTotalReq), 0, 0);
        cardsGrid.add(metricCard("Successful Lookups", lblSuccessReq), 1, 0);
        cardsGrid.add(metricCard("Blocked Requests", lblBlockedReq), 2, 0);
        cardsGrid.add(metricCard("Failed / Timeout", lblFailedReq), 3, 0);
        cardsGrid.add(metricCard("Cache Hits", lblCacheHits), 0, 1);
        cardsGrid.add(metricCard("Cache Misses", lblCacheMisses), 1, 1);
        cardsGrid.add(metricCard("Cache Hit Percentage", lblHitRate), 2, 1);
        cardsGrid.add(metricCard("Avg Response Time", lblAvgLatency), 3, 1);

        securityPieChart = new PieChart();
        securityPieChart.setTitle("Allowed vs Blocked Requests");
        securityPieChart.setPrefHeight(240);

        cachePieChart = new PieChart();
        cachePieChart.setTitle("Cache Hits vs Misses");
        cachePieChart.setPrefHeight(240);

        HBox chartsRow = new HBox(12, securityPieChart, cachePieChart);
        HBox.setHgrow(securityPieChart, Priority.ALWAYS);
        HBox.setHgrow(cachePieChart, Priority.ALWAYS);

        recentTable = createHistoryTableView();
        recentTable.setOnMouseClicked(e -> {
            Map<String, Object> row = recentTable.getSelectionModel().getSelectedItem();
            if (row != null) {
                String reqId = String.valueOf(row.get("requestId"));
                selectedRequestId = reqId;
                requestSelector.setValue(reqId);
                switchPage("Live DNS Monitor");
                renderSelectedRequest();
            }
        });
        VBox.setVgrow(recentTable, Priority.ALWAYS);

        root.getChildren().addAll(cardsGrid, chartsRow, new Label("Recent DNS Requests (Click row to inspect pipeline)"), recentTable);
        return root;
    }

    private VBox metricCard(String label, Label valueLabel) {
        valueLabel.getStyleClass().add("metric-value");
        Label title = new Label(label);
        title.getStyleClass().add("metric-label");
        VBox box = new VBox(4, title, valueLabel);
        box.getStyleClass().add("card");
        box.setPrefWidth(260);
        return box;
    }

    private VBox buildLookupPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        HBox form = new HBox(10);
        txtLookupDomain = new TextField();
        txtLookupDomain.setPromptText("Enter domain name (e.g., cloudflare.com)");
        txtLookupDomain.setPrefWidth(320);

        cmbLookupType = new ComboBox<>(FXCollections.observableArrayList("A", "AAAA"));
        cmbLookupType.setValue("A");

        Button btnResolve = new Button("Send DNS Lookup Request");
        btnResolve.getStyleClass().add("action-button");
        btnResolve.setOnAction(e -> executeLookupAsync(txtLookupDomain.getText(), cmbLookupType.getValue()));

        form.getChildren().addAll(txtLookupDomain, cmbLookupType, btnResolve);

        txtLookupOutput = new TextArea();
        txtLookupOutput.setEditable(false);
        txtLookupOutput.setPrefHeight(350);

        root.getChildren().addAll(new Label("Manual TCP DNS Lookup Client"), form, txtLookupOutput);
        return root;
    }

    private void executeLookupAsync(String domain, String type) {
        if (domain == null || domain.isBlank()) return;
        new Thread(() -> {
            try {
                ResponseMessage resp = tcpClient.lookup(domain.trim(), type);
                requestResponsesMap.put(resp.getRequestId(), resp);
                Platform.runLater(() -> {
                    selectedRequestId = resp.getRequestId();
                    if (!recentRequestIds.contains(resp.getRequestId())) {
                        recentRequestIds.add(0, resp.getRequestId());
                    }
                    requestSelector.setValue(resp.getRequestId());
                    renderSelectedRequest();

                    if (txtLookupOutput != null) {
                        StringBuilder sb = new StringBuilder();
                        sb.append("Request ID: ").append(resp.getRequestId()).append("\n");
                        sb.append("Domain:     ").append(resp.getDomain()).append(" (").append(resp.getRecordType()).append(")\n");
                        sb.append("Status:     ").append(resp.getStatus()).append("\n");
                        sb.append("Security:   ").append(resp.getSecurityDecision()).append("\n");
                        sb.append("Cache:      ").append(resp.getCacheStatus()).append("\n");
                        sb.append("Latency:    ").append(resp.getProcessingTimeMs()).append(" ms\n");
                        if (resp.getErrorMessage() != null) {
                            sb.append("Message:    ").append(resp.getErrorMessage()).append("\n");
                        }
                        sb.append("Records:\n");
                        for (DnsRecordInfo rec : resp.getRecords()) {
                            sb.append("  - ").append(rec.getAddress()).append(" (TTL: ").append(rec.getTtl()).append("s)\n");
                        }
                        txtLookupOutput.setText(sb.toString());
                    }
                    refreshActiveData();
                });
            } catch (Exception ex) {
                Platform.runLater(() -> showAlert("Lookup Error", ex.getMessage()));
            }
        }).start();
    }

    private VBox buildSecurityPolicyPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        chkFilteringEnabled = new CheckBox("Enable Local DNS Security Filtering Engine");
        chkFilteringEnabled.setSelected(true);

        cmbPolicyMode = new ComboBox<>(FXCollections.observableArrayList(
                "ALLOWLIST_OVERRIDES_BLOCKLIST",
                "BLOCKLIST_OVERRIDES_ALLOWLIST",
                "DENY_BY_DEFAULT"
        ));
        cmbPolicyMode.setValue("ALLOWLIST_OVERRIDES_BLOCKLIST");

        Button btnSavePolicy = new Button("Apply Security Policy");
        btnSavePolicy.getStyleClass().add("action-button");
        btnSavePolicy.setOnAction(e -> sendAdminCommand("UPDATE_CONFIG", null, Map.of(
                "filteringEnabled", chkFilteringEnabled.isSelected(),
                "policyMode", cmbPolicyMode.getValue()
        )));

        Label disclaimer = new Label("Note: Local blocklists enforce administrator-defined domain policies and do not replace external threat intelligence feeds.");
        disclaimer.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 12px;");

        root.getChildren().addAll(
                new Label("DNS Security Policy & Precedence Configuration"),
                chkFilteringEnabled,
                new HBox(10, new Label("Policy Evaluation Precedence:"), cmbPolicyMode),
                btnSavePolicy,
                disclaimer
        );
        return root;
    }

    private VBox buildBlocklistPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        TextField txtDomain = new TextField();
        txtDomain.setPromptText("Enter domain to block (e.g., tracker.example.com)");
        txtDomain.setPrefWidth(280);

        Button btnAdd = new Button("Add to Blocklist");
        btnAdd.getStyleClass().add("danger-button");
        btnAdd.setOnAction(e -> {
            sendAdminCommand("ADD_BLOCK", txtDomain.getText().trim(), null);
            txtDomain.clear();
        });

        Button btnRemove = new Button("Remove Selected");
        btnRemove.setOnAction(e -> {
            String sel = blocklistView.getSelectionModel().getSelectedItem();
            if (sel != null) sendAdminCommand("REMOVE_BLOCK", sel, null);
        });

        Button btnImport = new Button("Import sample_blocklist.txt");
        btnImport.setOnAction(e -> sendAdminCommand("IMPORT_BLOCKLIST", null, Map.of("fileName", "sample_blocklist.txt")));

        Button btnExport = new Button("Export Blocklist");
        btnExport.setOnAction(e -> sendAdminCommand("EXPORT_BLOCKLIST", null, Map.of("fileName", "exported_blocklist.txt")));

        blocklistView = new ListView<>();
        VBox.setVgrow(blocklistView, Priority.ALWAYS);

        root.getChildren().addAll(
                new Label("Blocked Domains (Matches exact domain and subdomains)"),
                new HBox(8, txtDomain, btnAdd, btnRemove, btnImport, btnExport),
                blocklistView
        );
        return root;
    }

    private VBox buildAllowlistPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        TextField txtDomain = new TextField();
        txtDomain.setPromptText("Enter domain to permit (e.g., safe.ads.example.com)");
        txtDomain.setPrefWidth(280);

        Button btnAdd = new Button("Add to Allowlist");
        btnAdd.getStyleClass().add("action-button");
        btnAdd.setOnAction(e -> {
            sendAdminCommand("ADD_ALLOW", txtDomain.getText().trim(), null);
            txtDomain.clear();
        });

        Button btnRemove = new Button("Remove Selected");
        btnRemove.setOnAction(e -> {
            String sel = allowlistView.getSelectionModel().getSelectedItem();
            if (sel != null) sendAdminCommand("REMOVE_ALLOW", sel, null);
        });

        allowlistView = new ListView<>();
        VBox.setVgrow(allowlistView, Priority.ALWAYS);

        root.getChildren().addAll(
                new Label("Permitted Allowlist Domains"),
                new HBox(8, txtDomain, btnAdd, btnRemove),
                allowlistView
        );
        return root;
    }

    @SuppressWarnings("unchecked")
    private VBox buildCachePage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        chkCacheEnabled = new CheckBox("DNS Caching Enabled");
        chkCacheEnabled.setSelected(true);
        txtCacheMax = new TextField("1024");
        txtCacheMax.setPrefWidth(90);

        Button btnApplyCache = new Button("Update Cache Settings");
        btnApplyCache.getStyleClass().add("action-button");
        btnApplyCache.setOnAction(e -> sendAdminCommand("UPDATE_CONFIG", null, Map.of(
                "cacheEnabled", chkCacheEnabled.isSelected(),
                "cacheMaxEntries", Integer.parseInt(txtCacheMax.getText().trim())
        )));

        Button btnClearCache = new Button("Clear All Cache");
        btnClearCache.getStyleClass().add("danger-button");
        btnClearCache.setOnAction(e -> {
            Alert confirm = new Alert(Alert.AlertType.CONFIRMATION, "Clear all cached DNS records?", ButtonType.YES, ButtonType.NO);
            confirm.showAndWait().ifPresent(bt -> {
                if (bt == ButtonType.YES) sendAdminCommand("CLEAR_CACHE", null, null);
            });
        });

        Button btnRemoveEntry = new Button("Evict Selected Domain");
        btnRemoveEntry.setOnAction(e -> {
            Map<String, Object> sel = cacheTable.getSelectionModel().getSelectedItem();
            if (sel != null) sendAdminCommand("REMOVE_CACHE", String.valueOf(sel.get("domain")), null);
        });

        cacheTable = new TableView<>();
        cacheTable.getColumns().addAll(
                col("Domain", "domain", 200),
                col("Type", "recordType", 70),
                col("Cached Records", "records", 240),
                col("Orig TTL (s)", "originalTtl", 95),
                col("Rem TTL (s)", "remainingTtl", 95),
                col("Inserted At", "insertedAt", 190),
                col("Expires At", "expiresAt", 190)
        );
        VBox.setVgrow(cacheTable, Priority.ALWAYS);

        root.getChildren().addAll(
                new Label("Bounded LRU DNS Cache Inspector"),
                new HBox(10, chkCacheEnabled, new Label("Max Entries:"), txtCacheMax, btnApplyCache, btnRemoveEntry, btnClearCache),
                cacheTable
        );
        return root;
    }

    private VBox buildHistoryPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        txtHistorySearch = new TextField();
        txtHistorySearch.setPromptText("Filter by domain, request ID, or client IP...");
        txtHistorySearch.setPrefWidth(300);

        Button btnSearch = new Button("Search History");
        btnSearch.getStyleClass().add("action-button");
        btnSearch.setOnAction(e -> refreshHistory());

        historyTable = createHistoryTableView();
        VBox.setVgrow(historyTable, Priority.ALWAYS);

        root.getChildren().addAll(
                new Label("Persistent SQLite DNS Query Audit History"),
                new HBox(10, txtHistorySearch, btnSearch),
                historyTable
        );
        return root;
    }

    @SuppressWarnings("unchecked")
    private TableView<Map<String, Object>> createHistoryTableView() {
        TableView<Map<String, Object>> tv = new TableView<>();
        tv.getColumns().addAll(
                col("Timestamp", "timestamp", 180),
                col("Request ID", "requestId", 115),
                col("Client IP", "clientIp", 110),
                col("Domain", "domain", 180),
                col("Type", "recordType", 60),
                col("Security", "securityDecision", 90),
                col("Cache", "cacheStatus", 80),
                col("Status", "status", 110),
                col("Time (ms)", "responseTimeMs", 80)
        );
        return tv;
    }

    @SuppressWarnings("unchecked")
    private VBox buildClientsPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        clientsTable = new TableView<>();
        clientsTable.getColumns().addAll(
                col("Session ID", "sessionId", 110),
                col("Client IP", "clientIp", 150),
                col("Client Port", "clientPort", 100),
                col("Status", "status", 120),
                col("Requests", "requestCount", 100),
                col("Connected At", "connectedAt", 200),
                col("Last Activity", "lastActivity", 200)
        );
        VBox.setVgrow(clientsTable, Priority.ALWAYS);

        root.getChildren().addAll(new Label("Active TCP Client Socket Sessions"), clientsTable);
        return root;
    }

    private VBox buildUpstreamSettingsPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");

        txtUpstreamHost = new TextField("1.1.1.1");
        txtUpstreamPort = new TextField("53");
        txtUdpTimeout = new TextField("2500");
        txtUdpRetries = new TextField("2");

        Button btnCloudflare = new Button("Preset: Cloudflare (1.1.1.1)");
        btnCloudflare.setOnAction(e -> { txtUpstreamHost.setText("1.1.1.1"); txtUpstreamPort.setText("53"); });

        Button btnGoogle = new Button("Preset: Google DNS (8.8.8.8)");
        btnGoogle.setOnAction(e -> { txtUpstreamHost.setText("8.8.8.8"); txtUpstreamPort.setText("53"); });

        Button btnSave = new Button("Save & Apply Upstream Settings");
        btnSave.getStyleClass().add("action-button");
        btnSave.setOnAction(e -> sendAdminCommand("UPDATE_CONFIG", null, Map.of(
                "upstreamHost", txtUpstreamHost.getText().trim(),
                "upstreamPort", Integer.parseInt(txtUpstreamPort.getText().trim()),
                "udpTimeoutMs", Integer.parseInt(txtUdpTimeout.getText().trim()),
                "udpRetries", Integer.parseInt(txtUdpRetries.getText().trim())
        )));

        Button btnTest = new Button("Test Upstream UDP Connectivity");
        btnTest.setOnAction(e -> new Thread(() -> {
            try {
                ResponseMessage r = tcpClient.sendCommand("TEST_UPSTREAM", null, null, null);
                Platform.runLater(() -> showAlert("Upstream Connectivity Test",
                        "Status: " + r.getStatus() + "\nDetails: " + r.getData() +
                        (r.getErrorMessage() != null ? "\nError: " + r.getErrorMessage() : "")));
            } catch (Exception ex) {
                Platform.runLater(() -> showAlert("Test Failed", ex.getMessage()));
            }
        }).start());

        Label securityNote = new Label("Security Notice: Standard UDP port 53 forwarding transmits DNS queries in plaintext without encryption.");
        securityNote.setStyle("-fx-text-fill: #fbbf24;");

        GridPane grid = new GridPane();
        grid.setHgap(12);
        grid.setVgap(10);
        grid.addRow(0, new Label("Upstream DNS IP:"), txtUpstreamHost);
        grid.addRow(1, new Label("Upstream UDP Port:"), txtUpstreamPort);
        grid.addRow(2, new Label("UDP Timeout (ms):"), txtUdpTimeout);
        grid.addRow(3, new Label("Max Retry Attempts:"), txtUdpRetries);

        root.getChildren().addAll(
                new Label("Upstream DNS Forwarding Resolver Settings"),
                new HBox(10, btnCloudflare, btnGoogle),
                grid,
                new HBox(10, btnSave, btnTest),
                securityNote
        );
        return root;
    }

    private VBox buildNetworkConfigPage() {
        VBox root = new VBox(10);
        root.getStyleClass().add("card");
        ServerConfig cfg = ServerConfig.loadDefault();
        root.getChildren().addAll(
                new Label("TCP Server Socket & Transport Configuration"),
                new Label("Bind Address: " + cfg.getBindAddress() + " (Localhost default for security; edit application.properties for remote access)"),
                new Label("TCP Listen Port: " + cfg.getPort()),
                new Label("Max Concurrent Client Threads: " + cfg.getMaxClients()),
                new Label("Framing Protocol: Newline-Delimited JSON (NDJSON) with " + cfg.getMaxMessageBytes() + "-byte max frame guard")
        );
        return root;
    }

    private VBox buildAnalyticsPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");
        CategoryAxis xAxis = new CategoryAxis();
        NumberAxis yAxis = new NumberAxis();
        statsBarChart = new BarChart<>(xAxis, yAxis);
        statsBarChart.setTitle("Gateway Request Breakdown");
        VBox.setVgrow(statsBarChart, Priority.ALWAYS);
        root.getChildren().addAll(new Label("Real-Time Gateway Analytics"), statsBarChart);
        return root;
    }

    private VBox buildLogsPage() {
        VBox root = new VBox(12);
        root.getStyleClass().add("card");
        txtLogsArea = new TextArea();
        txtLogsArea.setEditable(false);
        VBox.setVgrow(txtLogsArea, Priority.ALWAYS);
        Button btnReloadLogs = new Button("Refresh Application Logs");
        btnReloadLogs.getStyleClass().add("action-button");
        btnReloadLogs.setOnAction(e -> loadLogFile());
        root.getChildren().addAll(new Label("SLF4J / Logback Server Logs (logs/dnsense.log)"), btnReloadLogs, txtLogsArea);
        return root;
    }

    private VBox buildAboutPage() {
        VBox root = new VBox(10);
        root.getStyleClass().add("card");
        root.getChildren().addAll(
                new Label("DNSense — Policy-Based DNS Security Gateway & Network Monitor"),
                new Label("Architecture: Java 17 TCP ServerSocket / Socket + UDP DatagramSocket + dnsjava + SQLite + JavaFX"),
                new Label("Educational Prototype Notice: Designed to demonstrate concurrent TCP client-server socket programming, RFC-compliant DNS packet forwarding, LRU TTL caching, and deterministic policy filtering.")
        );
        return root;
    }

    private void sendAdminCommand(String command, String domain, Map<String, Object> payload) {
        new Thread(() -> {
            try {
                tcpClient.sendCommand(command, domain, null, payload);
                Platform.runLater(this::refreshActiveData);
            } catch (Exception e) {
                Platform.runLater(() -> showAlert("Command Failed", e.getMessage()));
            }
        }).start();
    }

    @SuppressWarnings("unchecked")
    private void refreshActiveData() {
        if (tcpClient == null || !tcpClient.isConnected()) return;
        new Thread(() -> {
            try {
                ResponseMessage statsResp = tcpClient.sendCommand("GET_STATS", null, null, null);
                ResponseMessage rulesResp = tcpClient.sendCommand("GET_RULES", null, null, null);
                ResponseMessage cacheResp = tcpClient.sendCommand("GET_CACHE", null, null, null);
                ResponseMessage clientsResp = tcpClient.sendCommand("GET_CLIENTS", null, null, null);
                ResponseMessage histResp = tcpClient.sendCommand("GET_HISTORY", null, null, Map.of("limit", 100, "offset", 0));

                Platform.runLater(() -> {
                    Map<String, Object> st = statsResp.getData();
                    lblTotalReq.setText(String.valueOf(st.get("totalRequests")));
                    lblSuccessReq.setText(String.valueOf(st.get("successfulRequests")));
                    lblBlockedReq.setText(String.valueOf(st.get("blockedRequests")));
                    lblFailedReq.setText(String.valueOf(st.get("failedRequests")));
                    lblCacheHits.setText(String.valueOf(st.get("cacheHits")));
                    lblCacheMisses.setText(String.valueOf(st.get("cacheMisses")));
                    lblHitRate.setText(st.get("cacheHitRate") + "%");
                    lblAvgLatency.setText(st.get("avgResponseTimeMs") + " ms");

                    long succ = Long.parseLong(String.valueOf(st.get("successfulRequests")));
                    long blk = Long.parseLong(String.valueOf(st.get("blockedRequests")));
                    long hits = Long.parseLong(String.valueOf(st.get("cacheHits")));
                    long misses = Long.parseLong(String.valueOf(st.get("cacheMisses")));

                    securityPieChart.setData(FXCollections.observableArrayList(
                            new PieChart.Data("Allowed (" + succ + ")", Math.max(0.001, succ)),
                            new PieChart.Data("Blocked (" + blk + ")", blk)
                    ));
                    cachePieChart.setData(FXCollections.observableArrayList(
                            new PieChart.Data("Cache Hits (" + hits + ")", hits),
                            new PieChart.Data("Cache Misses (" + misses + ")", Math.max(0.001, misses))
                    ));

                    if (statsBarChart != null) {
                        XYChart.Series<String, Number> series = new XYChart.Series<>();
                        series.setName("Requests");
                        series.getData().add(new XYChart.Data<>("Success", succ));
                        series.getData().add(new XYChart.Data<>("Blocked", blk));
                        series.getData().add(new XYChart.Data<>("Cache Hits", hits));
                        series.getData().add(new XYChart.Data<>("Cache Misses", misses));
                        statsBarChart.getData().setAll(series);
                    }

                    List<String> blocklist = (List<String>) rulesResp.getData().get("blocklist");
                    List<String> allowlist = (List<String>) rulesResp.getData().get("allowlist");
                    if (blocklistView != null && blocklist != null) {
                        blocklistView.setItems(FXCollections.observableArrayList(blocklist));
                    }
                    if (allowlistView != null && allowlist != null) {
                        allowlistView.setItems(FXCollections.observableArrayList(allowlist));
                    }

                    List<Map<String, Object>> cacheEntries = (List<Map<String, Object>>) cacheResp.getData().get("entries");
                    if (cacheTable != null && cacheEntries != null) {
                        cacheTable.setItems(FXCollections.observableArrayList(cacheEntries));
                    }

                    List<Map<String, Object>> clientList = (List<Map<String, Object>>) clientsResp.getData().get("clients");
                    if (clientsTable != null && clientList != null) {
                        clientsTable.setItems(FXCollections.observableArrayList(clientList));
                    }

                    List<Map<String, Object>> histList = (List<Map<String, Object>>) histResp.getData().get("history");
                    if (histList != null) {
                        if (recentTable != null) {
                            recentTable.setItems(FXCollections.observableArrayList(histList));
                        }
                        if (historyTable != null && (txtHistorySearch.getText() == null || txtHistorySearch.getText().isBlank())) {
                            historyTable.setItems(FXCollections.observableArrayList(histList));
                        }
                    }
                });
            } catch (Exception ignored) {}
        }).start();
    }

    @SuppressWarnings("unchecked")
    private void refreshHistory() {
        new Thread(() -> {
            try {
                ResponseMessage histResp = tcpClient.sendCommand("GET_HISTORY", null, null,
                        Map.of("search", txtHistorySearch.getText(), "limit", 200, "offset", 0));
                List<Map<String, Object>> histList = (List<Map<String, Object>>) histResp.getData().get("history");
                Platform.runLater(() -> historyTable.setItems(FXCollections.observableArrayList(histList)));
            } catch (Exception ignored) {}
        }).start();
    }

    private void loadLogFile() {
        try {
            Path logPath = Path.of("logs/dnsense.log");
            if (Files.exists(logPath)) {
                List<String> lines = Files.readAllLines(logPath);
                int start = Math.max(0, lines.size() - 150);
                txtLogsArea.setText(String.join("\n", lines.subList(start, lines.size())));
            } else {
                txtLogsArea.setText("Log file logs/dnsense.log not yet created.");
            }
        } catch (Exception e) {
            txtLogsArea.setText("Error reading logs: " + e.getMessage());
        }
    }

    private TableColumn<Map<String, Object>, String> col(String title, String key, double width) {
        TableColumn<Map<String, Object>, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(data -> new SimpleStringProperty(String.valueOf(data.getValue().getOrDefault(key, "-"))));
        return c;
    }

    private void showAlert(String title, String msg) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION, msg, ButtonType.OK);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.showAndWait();
    }

    @Override
    public void stop() {
        uiPoller.shutdownNow();
        if (tcpClient != null) tcpClient.close();
        if (embeddedServer != null) embeddedServer.close();
    }
}
