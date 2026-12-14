package com.cybersecurity.gui;

import com.cybersecurity.ai.AiAnalysisService;
import com.cybersecurity.ai.AiConfig;
import com.cybersecurity.ai.AiInsight;
import com.cybersecurity.alerts.AlertLogger;
import com.cybersecurity.alerts.FolderWatcher;
import com.cybersecurity.benchmark.BenchmarkPoint;
import com.cybersecurity.benchmark.BenchmarkRunner;
import com.cybersecurity.benchmark.SyntheticLogGenerator;
import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.engine.DetectionEngine;
import com.cybersecurity.loganalyzer.engine.IpRisk;
import com.cybersecurity.loganalyzer.engine.ParallelDetectionEngine;
import com.cybersecurity.loganalyzer.engine.RiskScorer;
import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.model.LogReadResult;
import com.cybersecurity.report.HtmlReportWriter;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Spinner;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Screen;
import javafx.geometry.Rectangle2D;
import javafx.stage.Stage;

import java.io.File;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Dashboard of the Parallel Cybersecurity Log Analyzer.
 *
 * Tabs: Dashboard (run + summary + charts + IP risk), Alerts and AI
 * (alerts table, AI assessment, questions), Benchmark (serial vs parallel
 * on large synthetic data) and Settings (detection thresholds).
 */
public class MainApp extends Application {

    private static final int MAX_TABLE_ROWS = 5000;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    // services
    private final AiAnalysisService aiService = new AiAnalysisService(AiConfig.fromEnvironment());
    private final AlertLogger alertLogger = new AlertLogger();
    private FolderWatcher watcher;
    private final AtomicBoolean busy = new AtomicBoolean(false);

    // state of the last analysis
    private File selectedFile;
    private String lastFileName = "";
    private List<LogEntry> lastRecords = List.of();
    private AnalysisResult lastResult;
    private List<IpRisk> lastRisks = List.of();
    private AiInsight lastInsight;
    private List<BenchmarkPoint> lastBenchmark = List.of();

    // header / controls
    private Label fileLabel;
    private Label statusLabel;
    private ProgressBar progress;
    private ComboBox<String> engineCombo;
    private ComboBox<Integer> threadCombo;
    private Button startButton;
    private Button exportButton;
    private Button watchButton;
    private Label watchLabel;

    // cards
    private Label totalValue, failedValue, successValue, alertsValue, ipsValue, riskValue;
    private Label serialTimeValue, parallelTimeValue, speedupValue;
    private VBox alertsCard, riskCard;

    // charts and tables
    private BarChart<String, Number> ruleChart;
    private LineChart<String, Number> timelineChart;
    private ObservableList<ObservableList<String>> riskData, recordData, alertData;
    private FilteredList<ObservableList<String>> filteredRecords;
    private Label recordsNote;

    // alerts & AI tab
    private Label alertBanner;
    private CheckBox aiCheck;
    private TextArea aiOutput;

    // benchmark tab
    private ComboBox<Integer> benchSizeCombo;
    private Button benchButton;
    private Label benchStatus;
    private ProgressBar benchProgress;
    private ObservableList<ObservableList<String>> benchData;
    private LineChart<Number, Number> speedupChart;

    // settings tab
    private Spinner<Integer> accThreshold, ipThreshold, multiThreshold, rapidThreshold, safThreshold;
    private CheckBox offHoursCheck;
    private Spinner<Integer> offStart, offEnd;

    @Override
    public void start(Stage stage) {
        TabPane tabs = new TabPane(
                tab("Dashboard", buildDashboard()),
                tab("Alerts & AI", buildAlertsTab()),
                tab("Benchmark", buildBenchmarkTab()),
                tab("Settings", buildSettingsTab()));
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        BorderPane root = new BorderPane();
        root.setTop(buildHeader(stage));
        root.setCenter(tabs);

        // Optimal window size: ~85% of the usable screen area (never larger than the design size),
        // centred, so the title bar and the minimize / maximize / close buttons are always visible.
        Rectangle2D area = Screen.getPrimary().getVisualBounds();
        double width = Math.min(1240, area.getWidth() * 0.85);
        double height = Math.min(800, area.getHeight() * 0.85);
        Scene scene = new Scene(root, width, height);
        scene.getStylesheets().add(getClass().getResource("/styles/theme.css").toExternalForm());
        stage.setTitle("Parallel Cybersecurity Log Analyzer");
        stage.setScene(scene);
        stage.setMinWidth(Math.min(900, area.getWidth()));
        stage.setMinHeight(Math.min(600, area.getHeight()));
        stage.setX(area.getMinX() + (area.getWidth() - width) / 2);
        stage.setY(area.getMinY() + (area.getHeight() - height) / 2);
        // The window's own X button asks: Exit (permanent) / Minimize (temporary) / Cancel.
        stage.setOnCloseRequest(e -> {
            e.consume();
            requestClose(stage);
        });
        stage.show();

        if (Boolean.getBoolean("analyzer.autobench")) {   // demo/testing hook
            benchSizeCombo.setValue(50_000);
            Platform.runLater(this::runBenchmark);
        }
        String auto = System.getProperty("analyzer.autoload");
        if (auto != null && !auto.isBlank()) {          // handy for demos
            Platform.runLater(() -> {
                selectedFile = new File(auto);
                fileLabel.setText(selectedFile.getName());
                runAnalysis(selectedFile);
            });
        }
    }

    // ------------------------------------------------------------------
    // Header
    // ------------------------------------------------------------------

    private Node buildHeader(Stage stage) {
        Label title = new Label("CYBERSECURITY LOG ANALYZER");
        title.getStyleClass().add("app-title");
        Label sub = new Label("Parallel detection of suspicious login activity  |  "
                + coresText());
        sub.getStyleClass().add("app-subtitle");
        VBox left = new VBox(2, title, sub);

        Label ai = badge("LOCAL ML: ON", true);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox header = new HBox(12, left, spacer, ai);
        header.setAlignment(Pos.CENTER_LEFT);
        header.getStyleClass().add("header");
        header.setOnMouseClicked(e -> {               // double-click the header to maximize / restore
            if (e.getClickCount() == 2 && e.getTarget() == header) stage.setMaximized(!stage.isMaximized());
        });
        return header;
    }

    /** Close = exit for good; Minimize = keep running in the taskbar; Cancel = stay. */
    private void requestClose(Stage stage) {
        javafx.scene.control.Alert a = new javafx.scene.control.Alert(
                javafx.scene.control.Alert.AlertType.CONFIRMATION);
        a.setTitle("Close Log Analyzer");
        a.setHeaderText("Close the application?");
        a.setContentText("Exit closes it permanently. Minimize hides it temporarily in the taskbar.");
        ButtonType exit = new ButtonType("Exit", ButtonBar.ButtonData.OK_DONE);
        ButtonType min = new ButtonType("Minimize", ButtonBar.ButtonData.OTHER);
        ButtonType cancel = new ButtonType("Cancel", ButtonBar.ButtonData.CANCEL_CLOSE);
        a.getButtonTypes().setAll(exit, min, cancel);
        a.initOwner(stage);
        a.getDialogPane().getStylesheets().add(getClass().getResource("/styles/theme.css").toExternalForm());
        ButtonType choice = a.showAndWait().orElse(cancel);
        if (choice == exit) {
            if (watcher != null) watcher.stop();
            Platform.exit();
        } else if (choice == min) {
            stage.setIconified(true);
        }
    }

    private Label badge(String text, boolean on) {
        Label l = new Label(text);
        l.getStyleClass().add("badge");
        if (!on) l.getStyleClass().add("badge-off");
        return l;
    }

    // ------------------------------------------------------------------
    // Dashboard tab
    // ------------------------------------------------------------------

    private Node buildDashboard() {
        Button browse = new Button("Browse Log File");
        browse.setOnAction(e -> chooseFile(browse));
        fileLabel = new Label("No file selected");
        fileLabel.getStyleClass().add("muted");

        engineCombo = new ComboBox<>(FXCollections.observableArrayList("Parallel", "Serial"));
        engineCombo.setValue("Parallel");
        threadCombo = new ComboBox<>(FXCollections.observableArrayList(1, 2, 4, 8, 16));
        int cores = Runtime.getRuntime().availableProcessors();
        threadCombo.setValue(cores >= 8 ? 8 : (cores >= 4 ? 4 : 2));

        startButton = new Button("Start Analysis");
        startButton.getStyleClass().add("button-primary");
        startButton.setOnAction(e -> {
            if (selectedFile == null) {
                info("No file selected", "Please choose a log file first (.csv, .txt or .log).");
            } else {
                runAnalysis(selectedFile);
            }
        });
        Button reset = new Button("Reset");
        reset.setOnAction(e -> resetAll());
        exportButton = new Button("Export Report");
        exportButton.setDisable(true);
        exportButton.setOnAction(e -> exportReport());

        HBox controls = new HBox(10, browse, fileLabel, spacer(), label("Engine"), engineCombo,
                label("Threads"), threadCombo, startButton, reset, exportButton);
        controls.setAlignment(Pos.CENTER_LEFT);

        watchButton = new Button("Watch Folder...");
        watchButton.setOnAction(e -> toggleWatch(watchButton));
        watchLabel = new Label("Auto-analyse new files dropped into a folder and raise alerts.");
        watchLabel.getStyleClass().add("muted");
        HBox watchRow = new HBox(10, watchButton, watchLabel);
        watchRow.setAlignment(Pos.CENTER_LEFT);

        progress = new ProgressBar(0);
        progress.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(progress, Priority.ALWAYS);
        statusLabel = new Label("Ready.");
        statusLabel.getStyleClass().add("muted");
        HBox progressRow = new HBox(12, progress, statusLabel);
        progressRow.setAlignment(Pos.CENTER_LEFT);

        // summary cards
        totalValue = new Label("0");
        failedValue = new Label("0");
        successValue = new Label("0");
        alertsValue = new Label("0");
        ipsValue = new Label("0");
        riskValue = new Label("-");
        serialTimeValue = new Label("-");
        parallelTimeValue = new Label("-");
        speedupValue = new Label("-");
        alertsCard = card("ALERTS", alertsValue);
        riskCard = card("OVERALL RISK", riskValue);
        FlowPane cards = new FlowPane(12, 12,
                card("LOG ENTRIES", totalValue), card("FAILED LOGINS", failedValue),
                card("SUCCESSFUL LOGINS", successValue), alertsCard,
                card("SUSPICIOUS IPS", ipsValue), riskCard,
                card("SERIAL TIME", serialTimeValue), card("PARALLEL TIME", parallelTimeValue),
                card("SPEEDUP", speedupValue));

        // charts
        ruleChart = new BarChart<>(new CategoryAxis(), numberAxis("Alerts"));
        ruleChart.setTitle("Alerts by Rule");
        ruleChart.setLegendVisible(false);
        ruleChart.setAnimated(false);
        ruleChart.setPrefHeight(280);
        timelineChart = new LineChart<>(new CategoryAxis(), numberAxis("Failed logins"));
        timelineChart.setTitle("Failed Logins Over Time");
        timelineChart.setLegendVisible(false);
        timelineChart.setAnimated(false);
        timelineChart.setCreateSymbols(false);
        timelineChart.setPrefHeight(280);
        HBox charts = new HBox(12, ruleChart, timelineChart);
        HBox.setHgrow(ruleChart, Priority.ALWAYS);
        HBox.setHgrow(timelineChart, Priority.ALWAYS);

        // IP risk table
        riskData = FXCollections.observableArrayList();
        TableView<ObservableList<String>> riskTable = table(riskData,
                new String[]{"IP Address", "Risk Score", "Level", "Alerts", "Rules Triggered"}, 2);
        riskTable.setPrefHeight(190);
        riskTable.setPlaceholder(new Label("No risky IP addresses."));

        // records table with search
        searchFieldInit();
        recordData = FXCollections.observableArrayList();
        filteredRecords = new FilteredList<>(recordData, r -> true);
        TableView<ObservableList<String>> recordTable = table(filteredRecords,
                new String[]{"Timestamp", "IP Address", "Username", "Status"}, 3);
        recordTable.setPrefHeight(260);
        recordTable.setPlaceholder(new Label("Suspicious log records will appear here."));
        recordsNote = new Label("");
        recordsNote.getStyleClass().add("muted");
        HBox recHeader = new HBox(12, sectionTitle("Suspicious Log Records"), spacer(), recordsNote, searchBox);
        recHeader.setAlignment(Pos.CENTER_LEFT);

        VBox content = new VBox(14, controls, watchRow, progressRow, cards, charts,
                sectionTitle("IP Risk Ranking"), riskTable, recHeader, recordTable);
        content.setPadding(new Insets(16, 24, 20, 24));
        return scroll(content);
    }

    private TextField searchBox;

    private void searchFieldInit() {
        searchBox = new TextField();
        searchBox.setPromptText("Search IP, user or status...");
        searchBox.setPrefWidth(260);
        searchBox.textProperty().addListener((o, a, text) -> {
            String q = text == null ? "" : text.trim().toLowerCase();
            filteredRecords.setPredicate(row -> q.isEmpty()
                    || row.stream().anyMatch(c -> c.toLowerCase().contains(q)));
        });
    }

    // ------------------------------------------------------------------
    // Alerts & AI tab
    // ------------------------------------------------------------------

    private Node buildAlertsTab() {
        alertBanner = new Label("No alerts yet. Run an analysis to see results.");
        alertBanner.setMaxWidth(Double.MAX_VALUE);
        alertBanner.getStyleClass().add("banner-ok");

        alertData = FXCollections.observableArrayList();
        TableView<ObservableList<String>> alertTable = table(alertData,
                new String[]{"Severity", "Rule", "IP Address", "Username", "Events", "Description"}, 0);
        alertTable.setPrefHeight(300);
        alertTable.getColumns().get(5).setPrefWidth(480);
        alertTable.setPlaceholder(new Label("No alerts generated yet."));

        aiCheck = new CheckBox("Use local Ollama assistant for explanations (all detection stays local)");
        aiCheck.setSelected(true);
        aiCheck.setDisable(false);

        aiOutput = new TextArea();
        aiOutput.setEditable(false);
        aiOutput.setWrapText(true);
        aiOutput.setPrefRowCount(11);
        aiOutput.setPromptText("Local Isolation Forest analysis always runs. Start Ollama to add local AI explanations.");

        VBox content = new VBox(12,
                sectionTitle("Security Alerts"), alertBanner, alertTable,
                sectionTitle("AI Risk Assessment"), aiCheck, aiOutput);
        content.setPadding(new Insets(16, 24, 20, 24));
        return scroll(content);
    }

    // ------------------------------------------------------------------
    // Benchmark tab
    // ------------------------------------------------------------------

    private Node buildBenchmarkTab() {
        Label intro = new Label("Compares the serial engine with the parallel engine on generated login logs. "
                + "Each configuration gets 1 warm-up run and 3 timed runs (median reported). "
                + "'Threading gain' compares k threads with the same data partitioning on a single worker, "
                + "so it shows only what real concurrency adds; partitioning alone also helps cache locality. "
                + "Speedup depends on your CPU: this machine has "
                + coresText() + ".");
        intro.setWrapText(true);
        intro.getStyleClass().add("muted");

        benchSizeCombo = new ComboBox<>(FXCollections.observableArrayList(10_000, 50_000, 200_000, 500_000));
        benchSizeCombo.setValue(200_000);
        benchButton = new Button("Run Benchmark");
        benchButton.getStyleClass().add("button-primary");
        benchButton.setOnAction(e -> runBenchmark());
        benchProgress = new ProgressBar(0);
        benchProgress.setPrefWidth(220);
        benchStatus = new Label("Ready.");
        benchStatus.getStyleClass().add("muted");
        HBox row = new HBox(12, label("Log entries"), benchSizeCombo, benchButton, benchProgress, benchStatus);
        row.setAlignment(Pos.CENTER_LEFT);

        benchData = FXCollections.observableArrayList();
        TableView<ObservableList<String>> benchTable = table(benchData,
                new String[]{"Mode", "Time (ms)", "Speedup vs serial", "Efficiency", "Threading gain", "Alerts", "Same result"}, -1);
        benchTable.setPrefHeight(230);
        benchTable.setPlaceholder(new Label("Run the benchmark to see results."));

        NumberAxis x = new NumberAxis();
        x.setLabel("Threads");
        x.setMinorTickVisible(false);
        speedupChart = new LineChart<>(x, numberAxis("Speedup (x)"));
        speedupChart.setTitle("Speedup vs Threads");
        speedupChart.setAnimated(false);
        speedupChart.setPrefHeight(340);

        VBox content = new VBox(14, sectionTitle("Serial vs Parallel Benchmark"), intro, row, benchTable, speedupChart);
        content.setPadding(new Insets(16, 24, 20, 24));
        return scroll(content);
    }

    // ------------------------------------------------------------------
    // Settings tab
    // ------------------------------------------------------------------

    private Node buildSettingsTab() {
        DetectionConfig d = DetectionConfig.defaultConfig();
        accThreshold = spinner(1, 1000, d.getAccountFailureThreshold());
        ipThreshold = spinner(1, 1000, d.getIpFailureThreshold());
        multiThreshold = spinner(1, 1000, d.getMultipleUsernameThreshold());
        rapidThreshold = spinner(1, 1000, d.getRapidAttemptThreshold());
        safThreshold = spinner(1, 1000, d.getSuccessAfterFailureThreshold());
        offHoursCheck = new CheckBox("Flag successful logins during off-hours (optional, can be noisy)");
        offHoursCheck.setSelected(false);
        offStart = spinner(0, 23, 0);
        offEnd = spinner(1, 24, 5);

        javafx.scene.layout.GridPane g = new javafx.scene.layout.GridPane();
        g.setHgap(16);
        g.setVgap(12);
        int r = 0;
        g.addRow(r++, label("Failed logins on one account (per 10 min)"), accThreshold);
        g.addRow(r++, label("Failed logins from one IP (per 10 min)"), ipThreshold);
        g.addRow(r++, label("Different usernames from one IP (per 15 min)"), multiThreshold);
        g.addRow(r++, label("Rapid attempts from one IP (per minute)"), rapidThreshold);
        g.addRow(r++, label("Failures before a success (per 10 min)"), safThreshold);
        g.addRow(r++, offHoursCheck);
        g.addRow(r++, label("Off-hours start hour (inclusive)"), offStart);
        g.addRow(r++, label("Off-hours end hour (exclusive)"), offEnd);

        Label note = new Label("Changes apply to the next analysis or benchmark run. "
                + "Lower thresholds detect more but raise more false alarms.");
        note.getStyleClass().add("muted");
        note.setWrapText(true);
        Button defaults = new Button("Restore Defaults");
        defaults.setOnAction(e -> {
            accThreshold.getValueFactory().setValue(d.getAccountFailureThreshold());
            ipThreshold.getValueFactory().setValue(d.getIpFailureThreshold());
            multiThreshold.getValueFactory().setValue(d.getMultipleUsernameThreshold());
            rapidThreshold.getValueFactory().setValue(d.getRapidAttemptThreshold());
            safThreshold.getValueFactory().setValue(d.getSuccessAfterFailureThreshold());
            offHoursCheck.setSelected(false);
            offStart.getValueFactory().setValue(0);
            offEnd.getValueFactory().setValue(5);
        });

        Label integ = new Label("Local AI: Ollama at " + AiConfig.fromEnvironment().getBaseUrl()
                + " (model " + AiConfig.fromEnvironment().getModel() + ") - no API key required"
                + "     |     Alert log: " + alertLogger.getLogFile());
        integ.getStyleClass().add("muted");
        integ.setWrapText(true);

        VBox content = new VBox(16, sectionTitle("Detection Thresholds"), g, note, defaults,
                sectionTitle("Integrations"), integ);
        content.setPadding(new Insets(16, 24, 20, 24));
        return scroll(content);
    }

    /** Builds the detection configuration from the settings tab (defaults if invalid). */
    private DetectionConfig currentConfig() {
        try {
            DetectionConfig d = DetectionConfig.defaultConfig();
            DetectionConfig c = new DetectionConfig(
                    accThreshold.getValue(), d.getAccountFailureWindowMinutes(),
                    ipThreshold.getValue(), d.getIpFailureWindowMinutes(),
                    multiThreshold.getValue(), d.getMultipleUsernameWindowMinutes(),
                    rapidThreshold.getValue(), d.getRapidAttemptWindowMinutes(),
                    safThreshold.getValue(), d.getSuccessAfterFailureWindowMinutes());
            c.setOffHours(offHoursCheck.isSelected(), offStart.getValue(), offEnd.getValue());
            return c;
        } catch (RuntimeException e) {
            return DetectionConfig.defaultConfig();
        }
    }

    // ------------------------------------------------------------------
    // Analysis
    // ------------------------------------------------------------------

    private File pendingFile;

    /** Everything computed on the worker thread for one scan. */
    private static final class Scan {
        String fileName;
        int rejected;
        int threads;
        List<LogEntry> records;
        AnalysisResult result;
        List<IpRisk> risks;
        long serialNs, parallelNs;
        List<List<String>> suspiciousRows;
        boolean rowsTruncated;
        Map<String, Integer> ruleCounts;
        List<String> timelineLabels;
        List<Integer> timelineValues;
    }

    private void runAnalysis(File file) {
        if (!busy.compareAndSet(false, true)) {
            pendingFile = file;                       // run right after the current scan
            statusLabel.setText("Another analysis is running; this file is queued.");
            return;
        }
        startButton.setDisable(true);
        progress.progressProperty().unbind();
        progress.setProgress(0);

        DetectionConfig config = currentConfig();
        boolean parallelPrimary = "Parallel".equals(engineCombo.getValue());
        int threads = threadCombo.getValue();
        boolean useAi = aiCheck.isSelected();

        Task<Scan> task = new Task<>() {
            @Override
            protected Scan call() {
                updateMessage("Reading " + file.getName() + "...");
                updateProgress(10, 100);
                LogReadResult read = new LogReader().readFile(file.toPath());
                if (read.getTotalValidRecords() == 0) {
                    List<String> errs = read.getErrors();
                    throw new IllegalStateException(errs.isEmpty()
                            ? "No valid log records were found in this file." : errs.get(0));
                }
                List<LogEntry> records = read.getValidRecords();

                // Untimed warm-up (small/medium files) so the engine that runs first
                // does not pay the JIT compilation cost and skew the comparison.
                if (records.size() <= 100_000) {
                    updateMessage("Warming up...");
                    new DetectionEngine(config).analyze(records);
                    new ParallelDetectionEngine(config).analyze(records, threads);
                }

                updateMessage("Running serial engine...");
                updateProgress(35, 100);
                long t0 = System.nanoTime();
                AnalysisResult serial = new DetectionEngine(config).analyze(records);
                long serialNs = System.nanoTime() - t0;

                updateMessage("Running parallel engine (" + threads + " threads)...");
                updateProgress(60, 100);
                long t1 = System.nanoTime();
                AnalysisResult parallel = new ParallelDetectionEngine(config).analyze(records, threads);
                long parallelNs = System.nanoTime() - t1;

                updateMessage("Preparing dashboard...");
                updateProgress(85, 100);
                Scan s = new Scan();
                s.fileName = file.getName();
                s.rejected = read.getTotalRejectedRecords();
                s.threads = threads;
                s.records = records;
                s.result = parallelPrimary ? parallel : serial;
                s.risks = RiskScorer.score(s.result);
                s.serialNs = serialNs;
                s.parallelNs = parallelNs;
                prepareViews(s);
                updateProgress(100, 100);
                return s;
            }
        };
        progress.progressProperty().bind(task.progressProperty());
        statusLabel.textProperty().bind(task.messageProperty());
        task.setOnSucceeded(e -> {
            unbindStatus();
            applyScan(task.getValue(), useAi);
            finishRun();
        });
        task.setOnFailed(e -> {
            unbindStatus();
            Throwable ex = task.getException();
            statusLabel.setText("Analysis failed.");
            info("Analysis failed", ex == null ? "Unknown error." : String.valueOf(ex.getMessage()));
            finishRun();
        });
        daemon(task, "analysis");
    }

    private void unbindStatus() {
        progress.progressProperty().unbind();
        statusLabel.textProperty().unbind();
    }

    private void finishRun() {
        busy.set(false);
        startButton.setDisable(false);
        File next = pendingFile;
        pendingFile = null;
        if (next != null) runAnalysis(next);
    }

    /** Computes table rows, rule counts and the failed-login timeline (worker thread). */
    private static void prepareViews(Scan s) {
        Set<String> suspicious = new HashSet<>(s.result.getSuspiciousIps());
        s.suspiciousRows = new ArrayList<>();
        for (LogEntry e : s.records) {
            if (suspicious.contains(e.getSourceIp())) {
                if (s.suspiciousRows.size() >= MAX_TABLE_ROWS) {
                    s.rowsTruncated = true;
                    break;
                }
                s.suspiciousRows.add(List.of(e.getTimestamp().format(TS), e.getSourceIp(),
                        e.getUsername(), e.getStatus()));
            }
        }

        s.ruleCounts = new LinkedHashMap<>();
        for (Alert a : s.result.getAlerts()) {
            s.ruleCounts.merge(a.getRuleId(), 1, Integer::sum);
        }

        s.timelineLabels = new ArrayList<>();
        s.timelineValues = new ArrayList<>();
        LocalDateTime min = null, max = null;
        for (LogEntry e : s.records) {
            LocalDateTime t = e.getTimestamp();
            if (min == null || t.isBefore(min)) min = t;
            if (max == null || t.isAfter(max)) max = t;
        }
        if (min == null) return;
        long totalSeconds = Math.max(1, Duration.between(min, max).getSeconds());
        int buckets = 24;
        double width = totalSeconds / (double) buckets;
        int[] counts = new int[buckets];
        for (LogEntry e : s.records) {
            if (e.isFailed()) {
                long off = Duration.between(min, e.getTimestamp()).getSeconds();
                counts[Math.min(buckets - 1, (int) (off / width))]++;
            }
        }
        DateTimeFormatter f = DateTimeFormatter.ofPattern(totalSeconds > 86_400 ? "MM-dd HH:mm" : "HH:mm");
        for (int i = 0; i < buckets; i++) {
            s.timelineLabels.add(min.plusSeconds((long) (i * width)).format(f));
            s.timelineValues.add(counts[i]);
        }
    }

    private void applyScan(Scan s, boolean useAi) {
        lastFileName = s.fileName;
        lastRecords = s.records;
        lastResult = s.result;
        lastRisks = s.risks;
        lastInsight = null;
        AnalysisResult r = s.result;

        totalValue.setText(String.format("%,d", r.getTotalEntries()));
        failedValue.setText(String.format("%,d", r.getFailedLogins()));
        successValue.setText(String.format("%,d", r.getSuccessfulLogins()));
        alertsValue.setText(String.valueOf(r.getAlerts().size()));
        ipsValue.setText(String.valueOf(r.getSuspiciousIps().size()));
        riskValue.setText(s.risks.isEmpty() ? "LOW" : s.risks.get(0).getLevel());
        serialTimeValue.setText(fmtMs(s.serialNs));
        parallelTimeValue.setText(fmtMs(s.parallelNs));
        speedupValue.setText(s.parallelNs > 0
                ? String.format("%.2fx", s.serialNs / (double) s.parallelNs) : "-");
        toggleClass(alertsCard, "card-alert", r.hasAlerts());
        toggleClass(riskCard, "card-alert", !s.risks.isEmpty() && s.risks.get(0).getScore() >= 40);

        // charts
        XYChart.Series<String, Number> rules = new XYChart.Series<>();
        s.ruleCounts.forEach((k, v) -> rules.getData().add(new XYChart.Data<>(k, v)));
        ruleChart.getData().setAll(List.of(rules));
        XYChart.Series<String, Number> line = new XYChart.Series<>();
        for (int i = 0; i < s.timelineLabels.size(); i++) {
            line.getData().add(new XYChart.Data<>(s.timelineLabels.get(i), s.timelineValues.get(i)));
        }
        timelineChart.getData().setAll(List.of(line));

        // tables
        riskData.setAll(s.risks.stream().map(x -> FXCollections.observableArrayList(
                x.getIp(), String.valueOf(x.getScore()), x.getLevel(),
                String.valueOf(x.getAlertCount()), String.join(", ", x.getRules()))).toList());
        recordData.setAll(s.suspiciousRows.stream().map(FXCollections::observableArrayList).toList());
        recordsNote.setText(s.rowsTruncated ? "showing first " + MAX_TABLE_ROWS + " rows" : "");
        alertData.setAll(r.getAlerts().stream().map(a -> FXCollections.observableArrayList(
                a.getSeverity(), a.getRuleId(), a.getSourceIp(), a.getUsername(),
                String.valueOf(a.getEventCount()), a.getDescription())).toList());

        exportButton.setDisable(false);
        statusLabel.setText("Done: " + r.getTotalEntries() + " entries, " + r.getAlerts().size() + " alert(s)"
                + (s.rejected > 0 ? ", " + s.rejected + " rejected row(s)" : "") + "."
                + (r.getTotalEntries() < 10_000 && s.parallelNs > s.serialNs
                        ? " Small file: thread start-up costs more than the work, so parallel is slower."
                        : ""));

        // alerts and local AI analysis
        if (!r.hasAlerts()) {
            alertBanner.setText("No rule-based alerts in " + s.fileName + ". Local ML will still check for unusual patterns.");
            setBannerAlert(false);
        } else {
            String headline = "\u26A0  " + r.getAlerts().size() + " security alert(s) from "
                    + r.getSuspiciousIps().size() + " suspicious IP address(es) in " + s.fileName;
            alertBanner.setText(headline);
            setBannerAlert(true);
            String topRisk = s.risks.isEmpty() ? "Review the Alerts & AI tab for details."
                    : "Top risk: " + s.risks.get(0).getIp() + " (score " + s.risks.get(0).getScore()
                      + ", " + s.risks.get(0).getLevel() + ").";
            popup(headline, topRisk + "\nAlerts are saved to " + alertLogger.getLogFile() + ".");
        }

        aiOutput.setText("Running local anomaly detection...");
        Task<AiInsight> ai = new Task<>() {
            @Override
            protected AiInsight call() {
                return useAi ? aiService.analyze(r, s.records)
                        : aiService.analyzeLocal(r, s.records);
            }
        };
        ai.setOnSucceeded(e -> {
            AiInsight in = ai.getValue();
            lastInsight = in;
            aiOutput.setText(in.toDisplayText());
            riskValue.setText(in.getRiskLevel());
            toggleClass(riskCard, "card-alert", "HIGH".equals(in.getRiskLevel()) || "CRITICAL".equals(in.getRiskLevel()));
            alertLogger.log(s.fileName, r, in);
        });
        ai.setOnFailed(e -> {
            aiOutput.setText("AI analysis failed unexpectedly.");
            alertLogger.log(s.fileName, r, null);
        });
        daemon(ai, "ai");
    }

    private static String coresText() {
        int c = Runtime.getRuntime().availableProcessors();
        return c + (c == 1 ? " CPU core" : " CPU cores") + " available";
    }

    private static String clean(String s) {
        return s == null ? "" : s.replaceAll("[^A-Za-z0-9._ -]", "?");
    }

    // ------------------------------------------------------------------
    // Benchmark
    // ------------------------------------------------------------------

    private void runBenchmark() {
        if (busy.get()) {
            benchStatus.setText("Wait for the current analysis to finish.");
            return;
        }
        int size = benchSizeCombo.getValue();
        DetectionConfig config = currentConfig();
        benchButton.setDisable(true);
        benchProgress.setProgress(0);   // no animation: keep the CPU free for timing

        Task<List<BenchmarkPoint>> task = new Task<>() {
            @Override
            protected List<BenchmarkPoint> call() {
                updateMessage("Generating " + String.format("%,d", size) + " log entries...");
                List<LogEntry> data = SyntheticLogGenerator.generate(size, 42L);
                return BenchmarkRunner.run(data, new int[]{1, 2, 4, 8, 16}, 1, 3, config,
                        msg -> updateMessage(msg));
            }
        };
        benchStatus.textProperty().bind(task.messageProperty());
        task.setOnSucceeded(e -> {
            benchStatus.textProperty().unbind();
            benchProgress.setProgress(1);
            benchButton.setDisable(false);
            showBenchmark(task.getValue());
        });
        task.setOnFailed(e -> {
            benchStatus.textProperty().unbind();
            benchProgress.setProgress(0);
            benchButton.setDisable(false);
            benchStatus.setText("Benchmark failed: " + (task.getException() == null ? "" : task.getException().getMessage()));
        });
        daemon(task, "benchmark");
    }

    private void showBenchmark(List<BenchmarkPoint> points) {
        lastBenchmark = points;
        benchData.setAll(points.stream().map(p -> FXCollections.observableArrayList(
                p.getLabel(), String.format("%.1f", p.getMillis()), String.format("%.2fx", p.getSpeedup()),
                String.format("%.0f%%", p.getEfficiency() * 100),
                p.getThreads() > 1 ? String.format("%.2fx", p.getThreadingGain()) : "-",
                String.valueOf(p.getAlerts()),
                p.isSameAsSerial() ? "yes" : "NO")).toList());

        int cores = Runtime.getRuntime().availableProcessors();
        XYChart.Series<Number, Number> measured = new XYChart.Series<>();
        measured.setName("Measured");
        XYChart.Series<Number, Number> noThreads = new XYChart.Series<>();
        noThreads.setName("Same partitions, 1 worker");
        XYChart.Series<Number, Number> ideal = new XYChart.Series<>();
        ideal.setName("Ideal (limited by " + cores + " core" + (cores > 1 ? "s" : "") + ")");
        for (BenchmarkPoint p : points) {
            if (p.getThreads() > 0) {
                measured.getData().add(new XYChart.Data<>(p.getThreads(), p.getSpeedup()));
                noThreads.getData().add(new XYChart.Data<>(p.getThreads(), p.getSpeedup() / p.getThreadingGain()));
                ideal.getData().add(new XYChart.Data<>(p.getThreads(), Math.min(p.getThreads(), cores)));
            }
        }
        speedupChart.getData().setAll(List.of(measured, noThreads, ideal));
        boolean allSame = points.stream().allMatch(BenchmarkPoint::isSameAsSerial);
        benchStatus.setText("Done. " + (allSame ? "All parallel runs matched the serial results."
                : "WARNING: a parallel result differed from serial."));
    }

    // ------------------------------------------------------------------
    // File, folder watch, export, reset
    // ------------------------------------------------------------------

    private void chooseFile(Node owner) {
        FileChooser fc = new FileChooser();
        fc.setTitle("Select log file");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Log files", "*.csv", "*.txt", "*.log"));
        File f = fc.showOpenDialog(owner.getScene().getWindow());
        if (f != null) {
            selectedFile = f;
            fileLabel.setText(f.getName());
        }
    }

    private void toggleWatch(Button button) {
        if (watcher != null && watcher.isRunning()) {
            watcher.stop();
            watcher = null;
            button.setText("Watch Folder...");
            watchLabel.setText("Folder watching stopped.");
            return;
        }
        DirectoryChooser dc = new DirectoryChooser();
        dc.setTitle("Folder to watch for new log files");
        File dir = dc.showDialog(button.getScene().getWindow());
        if (dir == null) return;
        try {
            watcher = new FolderWatcher(dir.toPath(), this::onWatchedFile);
            watcher.start();
            button.setText("Stop Watching");
            watchLabel.setText("Watching " + dir + "  (new .csv / .txt / .log files are analysed automatically)");
        } catch (Exception e) {
            watcher = null;
            info("Cannot watch folder", String.valueOf(e.getMessage()));
        }
    }

    private void onWatchedFile(Path p) {
        Platform.runLater(() -> {
            selectedFile = p.toFile();
            fileLabel.setText(selectedFile.getName());
            watchLabel.setText("New file detected: " + selectedFile.getName());
            runAnalysis(selectedFile);
        });
    }

    private void exportReport() {
        if (lastResult == null) return;
        FileChooser fc = new FileChooser();
        fc.setTitle("Save incident report");
        fc.setInitialFileName("incident-report.html");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("HTML report", "*.html"));
        File out = fc.showSaveDialog(exportButton.getScene().getWindow());
        if (out == null) return;
        try {
            HtmlReportWriter.write(out.toPath(),
                    HtmlReportWriter.build(lastFileName, lastResult, lastRisks, lastInsight, lastBenchmark));
            info("Report saved", out.getAbsolutePath() + "\n\nOpen it in a browser; use Print > Save as PDF for a PDF.");
        } catch (Exception e) {
            info("Export failed", String.valueOf(e.getMessage()));
        }
    }

    private void resetAll() {
        selectedFile = null;
        fileLabel.setText("No file selected");
        statusLabel.setText("Ready.");
        progress.setProgress(0);
        for (Label l : new Label[]{totalValue, failedValue, successValue, alertsValue, ipsValue}) l.setText("0");
        for (Label l : new Label[]{riskValue, serialTimeValue, parallelTimeValue, speedupValue}) l.setText("-");
        toggleClass(alertsCard, "card-alert", false);
        toggleClass(riskCard, "card-alert", false);
        ruleChart.getData().clear();
        timelineChart.getData().clear();
        riskData.clear();
        recordData.clear();
        alertData.clear();
        recordsNote.setText("");
        searchBox.clear();
        aiOutput.clear();
        alertBanner.setText("No alerts yet. Run an analysis to see results.");
        setBannerAlert(false);
        exportButton.setDisable(true);
        lastResult = null;
        lastInsight = null;
        lastRecords = List.of();
        lastRisks = List.of();
    }

    // ------------------------------------------------------------------
    // UI helpers
    // ------------------------------------------------------------------

    private void setBannerAlert(boolean alert) {
        alertBanner.getStyleClass().removeAll("banner-ok", "banner-alert");
        alertBanner.getStyleClass().add(alert ? "banner-alert" : "banner-ok");
    }

    private static void toggleClass(Node n, String cls, boolean on) {
        n.getStyleClass().remove(cls);
        if (on) n.getStyleClass().add(cls);
    }

    private static String fmtMs(long nanos) {
        double ms = nanos / 1_000_000.0;
        return ms >= 1000 ? String.format("%.2f s", ms / 1000) : String.format("%.1f ms", ms);
    }

    private static void daemon(Task<?> task, String name) {
        Thread t = new Thread(task, name);
        t.setDaemon(true);
        t.start();
    }

    private VBox card(String title, Label value) {
        Label t = new Label(title);
        t.getStyleClass().add("card-title");
        value.getStyleClass().add("card-value");
        VBox box = new VBox(2, t, value);
        box.getStyleClass().add("card");
        return box;
    }

    private static Label label(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("muted");
        return l;
    }

    private static Label sectionTitle(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("section-title");
        return l;
    }

    private static Region spacer() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }

    private static NumberAxis numberAxis(String label) {
        NumberAxis a = new NumberAxis();
        a.setLabel(label);
        return a;
    }

    private static Spinner<Integer> spinner(int min, int max, int value) {
        Spinner<Integer> s = new Spinner<>(min, max, value);
        s.setEditable(true);
        s.setPrefWidth(110);
        return s;
    }

    private static Tab tab(String title, Node content) {
        return new Tab(title, content);
    }

    private static ScrollPane scroll(Node content) {
        ScrollPane sp = new ScrollPane(content);
        sp.setFitToWidth(true);
        return sp;
    }

    /** Builds a read-only table of string rows; sevCol colours that column by severity (-1 = none). */
    @SuppressWarnings("deprecation")
    private static TableView<ObservableList<String>> table(ObservableList<ObservableList<String>> data,
                                                           String[] headers, int sevCol) {
        TableView<ObservableList<String>> tv = new TableView<>(data);
        for (int i = 0; i < headers.length; i++) {
            final int idx = i;
            TableColumn<ObservableList<String>, String> col = new TableColumn<>(headers[i]);
            col.setCellValueFactory(d -> new ReadOnlyStringWrapper(d.getValue().get(idx)));
            if (i == sevCol) {
                col.setCellFactory(c -> new TableCell<>() {
                    @Override
                    protected void updateItem(String item, boolean empty) {
                        super.updateItem(item, empty);
                        getStyleClass().removeIf(s -> s.startsWith("sev-"));
                        setText(empty ? null : item);
                        if (!empty && item != null) getStyleClass().add("sev-" + item);
                    }
                });
            }
            tv.getColumns().add(col);
        }
        tv.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        return tv;
    }

    private void popup(String header, String text) {
        javafx.scene.control.Alert a = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING);
        a.setTitle("Suspicious Activity Detected");
        a.setHeaderText(header);
        a.setContentText(text);
        a.getDialogPane().getStylesheets().add(getClass().getResource("/styles/theme.css").toExternalForm());
        a.show();                                  // non-blocking: the dashboard stays usable
    }

    private void info(String header, String text) {
        javafx.scene.control.Alert a = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.INFORMATION);
        a.setTitle("Log Analyzer");
        a.setHeaderText(header);
        a.setContentText(text);
        a.getDialogPane().getStylesheets().add(getClass().getResource("/styles/theme.css").toExternalForm());
        a.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
