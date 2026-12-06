package com.cybersecurity.gui;
import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.LogReadResult;
import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.engine.DetectionEngine;
import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.parallel.CpuParallelAnalyzer;
import com.cybersecurity.AnalysisResult;
import java.util.List;
import java.util.Set;
import javafx.collections.ObservableList;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableView;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.concurrent.Task;
import javafx.stage.FileChooser.ExtensionFilter;
import java.io.FileWriter;
import java.io.IOException;
import javafx.scene.control.TextField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.stage.Stage;
import javafx.stage.FileChooser;
import java.io.File;
import javafx.scene.control.ComboBox;
import javafx.scene.layout.HBox;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
public class MainApp extends Application{
        private File selectedLogFile;
        private TextField searchField;
        private ObservableList<ObservableList<String>> tableData;
        private Label totalLogsValue;
        private Label failedLoginsValue;
        private Label suspiciousAttemptsValue;
        private Label serialTimeValue;
        private Label parallelTimeValue;
        private Label cudaTimeValue;
        private Label speedupValue;
        private BarChart<String, Number> performanceChart;
        private long serialProcessingTime;
        private long parallelProcessingTime;
        private VBox createSummaryCard(String title, String value) {
        Label titleLabel = new Label(title);
        titleLabel.setFont(Font.font("Arial", 14));
        titleLabel.setTextFill(Color.web("#64748b"));
        Label valueLabel = new Label(value);
        if (title.equals("Serial Execution Time")) {
                serialTimeValue = valueLabel;
        } else if (title.equals("CPU Parallel Execution Time")) {
                parallelTimeValue = valueLabel;
        } else if (title.equals("CUDA Execution Time")) {
                cudaTimeValue = valueLabel;
        } else if (title.equals("Parallel Speedup")) {
                speedupValue = valueLabel;
        }
        if (title.equals("Total Log Entries")) {
                totalLogsValue = valueLabel;
        } else if (title.equals("Failed Login Attempts")) {
                failedLoginsValue = valueLabel;
        } else if (title.equals("Suspicious Login Attempts")) {
                suspiciousAttemptsValue = valueLabel;
        }
        valueLabel.setFont(Font.font("Arial", 28));
        valueLabel.setTextFill(Color.web("#172554"));
        
        VBox card = new VBox(12);
        card.setPadding(new Insets(20));
        card.setPrefWidth(250);
        card.setPrefHeight(130);
        card.setMinWidth(220);
        card.setStyle(
            "-fx-background-color: white;" +
            "-fx-background-radius: 10;" +
            "-fx-border-color: #e2e8f0;" +
            "-fx-border-radius: 10;"
    );
    card.getChildren().addAll(titleLabel, valueLabel);
    return card;
}
@Override
    public void start(Stage stage) {
       // Main layout
        BorderPane root = new BorderPane();
        root.setPadding(new Insets(25));
        root.setStyle("-fx-background-color: #f4f6fa;");
        // Application title
        Label title = new Label("Cybersecurity Log Analyzer");
        title.setFont(Font.font("Arial", 28));
        title.setTextFill(Color.web("#172554"));
        // Subtitle
        Label subtitle = new Label(
                "Parallel Processing and Suspicious Login Detection"
        );
        subtitle.setFont(Font.font("Arial", 14));
        subtitle.setTextFill(Color.web("#64748b"));
        // Welcome message
        Label welcome = new Label(
                "Welcome! Select a log file to begin security analysis."
        );
        welcome.setFont(Font.font("Arial", 16));
        // Browse button (functionality will be added next)
        Button browseButton = new Button("Browse Log File");
        // Analysis Mode Selection
        Label modeLabel = new Label("Select Analysis Mode:");
        modeLabel.setFont(Font.font("Arial", 16));
        ComboBox<String> modeComboBox = new ComboBox<>();
        modeComboBox.getItems().addAll(
        "Serial Processing",
        "CPU Parallel Processing",
        "CUDA Processing"
);
modeComboBox.setValue("Serial Processing");
// CPU Thread Count Selection
Label threadLabel = new Label("CPU Thread Count:");
threadLabel.setFont(Font.font("Arial", 16));
ComboBox<Integer> threadComboBox = new ComboBox<>();
threadComboBox.getItems().addAll(1, 2, 4, 8, 16);
threadComboBox.setValue(4);
threadComboBox.setPrefWidth(250);
modeComboBox.setPrefWidth(250);
modeComboBox.setStyle(
        "-fx-font-size: 14px;"
);
threadComboBox.setStyle(
        "-fx-font-size: 14px;"
);
        Label selectedFileLabel = new Label("No file selected");
        Label analysisStatusLabel = new Label(
        "Status: Ready | Please select a log file to begin."
);
        analysisStatusLabel.setFont(Font.font("Arial", 14));
        analysisStatusLabel.setTextFill(Color.web("#16a34a"));
        modeComboBox.setOnAction(event -> {
        analysisStatusLabel.setText(
                "Mode: " + modeComboBox.getValue()
                + " | Threads: " + threadComboBox.getValue()
        );
        analysisStatusLabel.setTextFill(Color.web("#2563eb"));
});
threadComboBox.setOnAction(event -> {
        analysisStatusLabel.setText(
                "Mode: " + modeComboBox.getValue()
                + " | Threads: " + threadComboBox.getValue()
        );
        analysisStatusLabel.setTextFill(Color.web("#2563eb"));
});
        Label progressLabel = new Label("Analysis Progress");
        progressLabel.setMaxWidth(Double.MAX_VALUE);
        progressLabel.setAlignment(Pos.CENTER);
        
        ProgressBar analysisProgressBar = new ProgressBar(0);
        analysisProgressBar.setMaxWidth(Double.MAX_VALUE);
        analysisProgressBar.setPrefHeight(18);
        analysisProgressBar.setStyle(
                "-fx-accent: #2563eb;"
                + "-fx-background-radius: 10;"
        );
        analysisProgressBar.setPrefWidth(400);
        analysisProgressBar.setMaxWidth(400);
        Label progressPercentLabel = new Label("0%");
        analysisProgressBar.progressProperty().addListener(
        (observable, oldValue, newValue) -> {
            int percentage = (int) Math.round(
                    newValue.doubleValue() * 100
            );
            progressPercentLabel.setText(percentage + "%");
        }
);
        progressPercentLabel.setFont(Font.font("Arial", 14));
        progressPercentLabel.setTextFill(Color.web("#172554"));
        HBox progressContainer = new HBox(12);
        progressContainer.setAlignment(Pos.CENTER);
        progressContainer.getChildren().addAll(
                analysisProgressBar,
                progressPercentLabel
        );
        Button startAnalysisButton = new Button("Start Analysis");
        startAnalysisButton.setDisable(true);
        Button resetButton = new Button("Reset");
        startAnalysisButton.setStyle(
                "-fx-background-color: #2563eb;" +
                "-fx-text-fill: white;" +
                "-fx-font-size: 14px;" +
                "-fx-padding: 10 25 10 25;" +
                "-fx-background-radius: 6;"
        );
        resetButton.setStyle(
                "-fx-background-color: #e2e8f0;" +
                "-fx-text-fill: #172554;" +
                "-fx-font-size: 14px;" +
                "-fx-padding: 10 25 10 25;" +
                "-fx-background-radius: 6;"
        );
        HBox actionButtons = new HBox(15);
        actionButtons.setAlignment(Pos.CENTER);
        actionButtons.getChildren().addAll(
                startAnalysisButton,
                resetButton
);
startAnalysisButton.setOnAction(event -> {
        if (selectedLogFile == null) {
                analysisStatusLabel.setText("Please select a log file first.");
                analysisStatusLabel.setTextFill(Color.web("#dc2626"));
                return;
        }
        if (modeComboBox.getValue().equals("CUDA Processing")) {
                analysisStatusLabel.setText(
                        "CUDA Processing is not connected yet."
                );
                analysisStatusLabel.setTextFill(Color.web("#d97706"));
                return;
        }
        File fileToAnalyze = selectedLogFile;
        String selectedMode = modeComboBox.getValue();
        int selectedThreads = threadComboBox.getValue();
        startAnalysisButton.setDisable(true);
        analysisProgressBar.setProgress(0);
        analysisStatusLabel.setText("Reading and analyzing log file...");
        analysisStatusLabel.setTextFill(Color.web("#2563eb"));
        Task<Void> analysisTask = new Task<>() {
                @Override
                protected Void call() throws Exception {
                        updateProgress(0, 100);
                        updateMessage("Reading log file...");
                        LogReader reader = new LogReader();
                        LogReadResult result = reader.readFile(
                                fileToAnalyze.toPath()
                        );
                        List<LogEntry> records = result.getValidRecords();
                        updateProgress(30, 100);
                        updateMessage("Log file loaded. Preparing analysis...");
                        if (records.isEmpty()) {
                                throw new IllegalStateException(
                                        "No valid log records found in this file."
                                );
                        }
                        Set<LogEntry> suspiciousRecords;
                        long processingTime;
                        if (selectedMode.equals("CPU Parallel Processing")) {
                                CpuParallelAnalyzer parallelAnalyzer =
                                new CpuParallelAnalyzer();
                                AnalysisResult parallelResult =
                                parallelAnalyzer.analyze(
                                         records,
                                         selectedThreads
                                        );
                                        suspiciousRecords =
                                        parallelResult.getSuspiciousRecords();
                                        processingTime =
                                        parallelResult.getProcessingTime();
                                        parallelProcessingTime = processingTime;
                                } else {
                                        DetectionEngine engine = new DetectionEngine(DetectionConfig.defaultConfig());
                                        com.cybersecurity.loganalyzer.model.AnalysisResult detectionResult = engine.analyze(records);
                                        java.util.Set<String> suspiciousIps = new java.util.HashSet<>(detectionResult.getSuspiciousIps());
                                        suspiciousRecords = records.stream()
                                                .filter(entry -> suspiciousIps.contains(entry.getSourceIp()))
                                                .collect(java.util.stream.Collectors.toSet());
                                        processingTime = detectionResult.getProcessingTimeNanos();
                                        serialProcessingTime = processingTime;
                                }
                                updateProgress(70, 100);
                                updateMessage("Analysis completed. Preparing dashboard...");
                                long failedCount = records.stream()
                                .filter(entry ->
                                        entry.getStatus().equalsIgnoreCase("FAILED")
                                )
                                .count();
                                Platform.runLater(() -> {
                                        serialTimeValue.setText(
                                                serialProcessingTime > 0
                                                ? String.format(
                                                        "%.3f ms",
                                                        serialProcessingTime / 1_000_000.0
                                                )
                                                : "Not measured"
                                        );
                                        parallelTimeValue.setText(
                                                parallelProcessingTime > 0
                                                ? String.format(
                                                        "%.3f ms",
                                                        parallelProcessingTime / 1_000_000.0
                                                )
                                                : "Not measured"
                                        );
                                        if (serialProcessingTime > 0
                                                && parallelProcessingTime > 0) {
                                                        double speedup =
                                                        (double) serialProcessingTime
                                                        / parallelProcessingTime;
                                                        speedupValue.setText(
                                                                String.format("%.2fx", speedup)
                                                        );
                                                }
                                                XYChart.Series<String, Number> executionSeries =
                                                new XYChart.Series<>();
                                                executionSeries.setName("Execution Time");
                                                if (serialProcessingTime > 0) {
                                                        executionSeries.getData().add(
                                                                new XYChart.Data<>(
                                                                        "Serial",
                                                                        serialProcessingTime / 1_000_000.0
                                                                )
                                                        );
                                                }
                                                if (parallelProcessingTime > 0) {
                                                        executionSeries.getData().add(
                                                                new XYChart.Data<>(
                                                                        "CPU Parallel",
                                                                        parallelProcessingTime / 1_000_000.0
                                                                )
                                                        );
                                                }
                                                performanceChart.getData().clear();
                                                performanceChart.getData().add(executionSeries);
                                                totalLogsValue.setText(
                                                        String.valueOf(records.size())
                                                );
                                                failedLoginsValue.setText(
                                                        String.valueOf(failedCount)
                                                );
                                                suspiciousAttemptsValue.setText(
                                                        String.valueOf(suspiciousRecords.size())
                                                );
                                                tableData.clear();
                                                for (LogEntry entry : records) {
                                                        boolean suspicious =
                                                        suspiciousRecords.contains(entry);
                                                        tableData.add(
                                                                FXCollections.observableArrayList(
                                                                        entry.getTimestamp().toString(),
                                                                        entry.getSourceIp(),
                                                                        entry.getUsername(),
                                                                        "LOGIN_ATTEMPT",
                                                                        suspicious
                                                                        ? "SUSPICIOUS - FAILED"
                                                                        : entry.getStatus()
                                                                )
                                                        );
                                                }
                                                analysisProgressBar.progressProperty().unbind();
                                                analysisProgressBar.setProgress(1.0);
                                                analysisStatusLabel.setText(
                                                        "Analysis completed! Valid Logs: "
                                                        + records.size()
                                                        + " | Rejected Logs: "
                                                        + result.getTotalRejectedRecords()
                                                );
                                                analysisStatusLabel.setTextFill(
                                                        Color.web("#16a34a")
                                                );
                                                startAnalysisButton.setDisable(false);
                                        });
                                        return null;
                                }
                        };
                        analysisTask.setOnFailed(taskEvent -> {
                                Throwable error = analysisTask.getException();
                                analysisProgressBar.progressProperty().unbind();
                                analysisProgressBar.setProgress(0);
                                analysisStatusLabel.setText(
                                        "Analysis failed: "
                                        + (error != null
                                                ? error.getMessage()
                                                : "An unexpected error occurred.")
                                        );
                                        analysisStatusLabel.setTextFill(Color.web("#dc2626"));
                                        startAnalysisButton.setDisable(false);
});
                        analysisProgressBar.progressProperty().bind(
                                analysisTask.progressProperty()
                        );
                        analysisTask.messageProperty().addListener(
                                (observable, oldMessage, newMessage) -> {
                                        analysisStatusLabel.setText(newMessage);
                                }
                        );
                        Thread analysisThread = new Thread(analysisTask);
                        analysisThread.setDaemon(true);
                        analysisThread.start();
                });
                resetButton.setOnAction(event -> {
                        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
                        alert.setTitle("Reset Dashboard");
                        alert.setHeaderText("Confirm Dashboard Reset");
                        alert.setContentText(
                                "Are you sure you want to reset the dashboard?"
                        );
                        alert.getButtonTypes().setAll(
                                ButtonType.YES,
                                ButtonType.NO
        );
        alert.showAndWait().ifPresent(response -> {
                if (response == ButtonType.YES) {
                        String currentTime = LocalDateTime.now().format(
                                DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss")
                        );
                        selectedLogFile = null;
                        startAnalysisButton.setDisable(true);
                        modeComboBox.setValue("Serial Processing");
                        threadComboBox.setValue(4);
                        totalLogsValue.setText("0");
                        failedLoginsValue.setText("0");
                        suspiciousAttemptsValue.setText("0");
                        analysisStatusLabel.setText(
                                "Status: Ready | Please select a log file to begin. | Last Updated: "
                                + currentTime
                        );
                        analysisStatusLabel.setTextFill(Color.web("#16a34a"));
                        analysisProgressBar.setProgress(0);
                        progressPercentLabel.setText("0%");
                        selectedFileLabel.setText("No file selected");
                        searchField.clear();
                        tableData.clear();
                }
        });
});
        selectedFileLabel.setFont(Font.font("Arial", 13));
        selectedFileLabel.setTextFill(Color.web("#475569"));
        browseButton.setOnAction(event -> {
                FileChooser fileChooser = new FileChooser();
                fileChooser.setTitle("Select Log File");
                fileChooser.getExtensionFilters().add(
                        new FileChooser.ExtensionFilter(
                                "Log Files (*.csv, *.txt)", "*.csv", "*.txt"
        )
    );
    File selectedFile = fileChooser.showOpenDialog(stage);
    if (selectedFile != null) {
        String fileName = selectedFile.getName().toLowerCase();
        if (fileName.endsWith(".csv") || fileName.endsWith(".txt")) {
                selectedLogFile = selectedFile;
                startAnalysisButton.setDisable(false);
                analysisStatusLabel.setText(
                        "Status: File selected successfully. Ready for analysis."
                );
analysisStatusLabel.setTextFill(Color.web("#16a34a"));
                double fileSizeKB = selectedFile.length() / 1024.0;
                double fileSizeMB = selectedFile.length() / (1024.0 * 1024.0);
                selectedFileLabel.setText(
                        "File Name: " + selectedFile.getName()
                        + "\nFile Path: " + selectedFile.getAbsolutePath()
                        + "\nFile Size: "
                        + String.format("%.2f", fileSizeKB) + " KB ("
                        + String.format("%.2f", fileSizeMB) + " MB)"
);
    } else {
        selectedLogFile = null;
        startAnalysisButton.setDisable(true);
        selectedFileLabel.setText(
                "Invalid file! Please select CSV or TXT."
        );
    }
    analysisStatusLabel.setText(
        "Status: Invalid file. Please select a CSV or TXT file."
);
analysisStatusLabel.setTextFill(Color.web("#dc2626"));
} else {
        selectedLogFile = null;
        startAnalysisButton.setDisable(true);
        selectedFileLabel.setText("No file selected");
        analysisStatusLabel.setText(
                "Status: File selection cancelled. You can try again."
        );
        analysisStatusLabel.setTextFill(Color.web("#64748b"));
}
});
        browseButton.setPrefWidth(180);
        browseButton.setPrefHeight(40);
        browseButton.setStyle(
                "-fx-background-color: #2563eb;" +
                "-fx-text-fill: white;" +
                "-fx-font-size: 14px;" +
                "-fx-background-radius: 6;"
        );
        // Total Log Entries Card
        VBox totalLogsCard = createSummaryCard(
        "Total Log Entries",
        "0"
);
        VBox failedLoginsCard = createSummaryCard(
        "Failed Login Attempts",
        "0"
);
        VBox suspiciousAttemptsCard = createSummaryCard(
        "Suspicious Login Attempts",
        "0"
);
        // Dashboard content
        VBox content = new VBox(20);
        content.setAlignment(Pos.CENTER);
        // Summary cards arranged horizontally
        HBox summaryCards = new HBox(15);
        summaryCards.setAlignment(Pos.CENTER);
        summaryCards.setPadding(new Insets(15));
        summaryCards.setMaxWidth(Double.MAX_VALUE);
        summaryCards.getChildren().addAll(
        totalLogsCard,
        failedLoginsCard,
        suspiciousAttemptsCard
);
// Analysis Results Tabl
TableView<ObservableList<String>> resultsTable = new TableView<>();
tableData = FXCollections.observableArrayList();
FilteredList<ObservableList<String>> filteredData =
        new FilteredList<>(tableData, row -> true);
resultsTable.setItems(filteredData);
TableColumn<ObservableList<String>, String> timestampColumn =
new TableColumn<>("Timestamp");
timestampColumn.setCellValueFactory(
        data -> new ReadOnlyStringWrapper(data.getValue().get(0))
);
TableColumn<ObservableList<String>, String> ipColumn =
new TableColumn<>("IP Address");
ipColumn.setCellValueFactory(
        data -> new ReadOnlyStringWrapper(data.getValue().get(1))
);
TableColumn<ObservableList<String>, String> usernameColumn =
new TableColumn<>("Username");
usernameColumn.setCellValueFactory(
        data -> new ReadOnlyStringWrapper(data.getValue().get(2))
);
TableColumn<ObservableList<String>, String> eventColumn =
new TableColumn<>("Event Type");
eventColumn.setCellValueFactory(
        data -> new ReadOnlyStringWrapper(data.getValue().get(3))
);
TableColumn<ObservableList<String>, String> statusColumn =
new TableColumn<>("Status");
statusColumn.setCellValueFactory(
        data -> new ReadOnlyStringWrapper(data.getValue().get(4))
);
resultsTable.getColumns().addAll(
        timestampColumn,
        ipColumn,
        usernameColumn,
        eventColumn,
        statusColumn
);
searchField = new TextField();
searchField.setPromptText(
        "Search by timestamp, IP, username, event type, or status..."
);
searchField.setMaxWidth(Double.MAX_VALUE);
Button clearSearchButton = new Button("Clear Search");
clearSearchButton.setStyle(
        "-fx-background-color: #64748b;"
        + "-fx-text-fill: white;"
        + "-fx-font-size: 12px;"
        + "-fx-padding: 8 14 8 14;"
        + "-fx-background-radius: 6;"
);
clearSearchButton.setOnAction(event -> {
    searchField.clear();
});
Button clearResultsButton = new Button("Clear Results");
clearResultsButton.setStyle(
        "-fx-background-color: #dc2626;"
        + "-fx-text-fill: white;"
        + "-fx-font-size: 12px;"
        + "-fx-padding: 8 14 8 14;"
        + "-fx-background-radius: 6;"
);
clearResultsButton.setOnAction(event -> {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.setTitle("Clear Analysis Results");
        alert.setHeaderText("Confirm Clear Results");
        alert.setContentText(
                "Are you sure you want to clear all analysis results?"
        );
        alert.getButtonTypes().setAll(
                ButtonType.YES,
                ButtonType.NO
        );
        alert.showAndWait().ifPresent(response -> {
                if (response == ButtonType.YES) {
                        tableData.clear();
                        searchField.clear();
                        analysisStatusLabel.setText(
                                "Analysis results cleared."
                        );
                        analysisStatusLabel.setTextFill(
                                Color.web("#16a34a")
                        );
                }
        });
});
Button exportButton = new Button("Export CSV");
exportButton.setStyle(
        "-fx-background-color: #2563eb;"
        + "-fx-text-fill: white;"
        + "-fx-font-size: 12px;"
        + "-fx-padding: 8 14 8 14;"
        + "-fx-background-radius: 6;"
);
exportButton.setOnAction(event -> {
    if (filteredData.isEmpty()) {
        analysisStatusLabel.setText(
                "No results available to export."
        );
        analysisStatusLabel.setTextFill(Color.web("#d97706"));
        return;
    }
    Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
alert.setTitle("Confirm CSV Export");
alert.setHeaderText("Export Analysis Results");
alert.setContentText(
        "Do you want to export the current analysis results to a CSV file?"
);
alert.getButtonTypes().setAll(
        ButtonType.YES,
        ButtonType.NO
);
java.util.Optional<ButtonType> response = alert.showAndWait();
if (response.isEmpty() || response.get() != ButtonType.YES) {
        return;
}
    FileChooser fileChooser = new FileChooser();
    fileChooser.setTitle("Save Analysis Results");
    fileChooser.setInitialFileName("analysis-results.csv");
    fileChooser.getExtensionFilters().add(
            new FileChooser.ExtensionFilter(
                    "CSV Files (*.csv)", "*.csv"
            )
    );
    File file = fileChooser.showSaveDialog(stage);
    if (file != null) {
        try (FileWriter writer = new FileWriter(file)) {
            writer.write(
                    "Timestamp,IP Address,Username,Event Type,Status\n"
            );
            for (ObservableList<String> row : filteredData) {
                for (int i = 0; i < row.size(); i++) {
                    String value = row.get(i) == null
                            ? ""
                            : row.get(i);
                    writer.write(
                            "\"" + value.replace("\"", "\"\"") + "\""
                    );
                    if (i < row.size() - 1) {
                        writer.write(",");
                    }
                }
                writer.write(System.lineSeparator());
            }
            analysisStatusLabel.setText(
                    "Results exported successfully."
            );
            analysisStatusLabel.setTextFill(Color.web("#16a34a"));
            Alert successAlert = new Alert(Alert.AlertType.INFORMATION);
            successAlert.setTitle("Export Successful");
            successAlert.setHeaderText("CSV File Exported");
            successAlert.setContentText(
                "Your analysis results have been exported successfully."
        );
successAlert.showAndWait();
        } catch (IOException ex) {
            analysisStatusLabel.setText(
                    "Export failed: " + ex.getMessage()
            );
            analysisStatusLabel.setTextFill(Color.web("#dc2626"));
        }
    }
});
searchField.textProperty().addListener(
        (observable, oldValue, newValue) -> {
            String searchText = newValue == null
                    ? ""
                    : newValue.toLowerCase().trim();
            filteredData.setPredicate(row -> {
                if (searchText.isEmpty()) {
                    return true;
                }
                return row.stream().anyMatch(value ->
                        value != null
                        && value.toLowerCase().contains(searchText)
                );
            });
        }
);
resultsTable.setPlaceholder(
        new Label("No analysis results available yet.")
);
resultsTable.setColumnResizePolicy(
        TableView.CONSTRAINED_RESIZE_POLICY
);
resultsTable.setPrefHeight(250);
resultsTable.setStyle(
        "-fx-font-size: 13px;"
);
resultsTable.setRowFactory(table -> new javafx.scene.control.TableRow<>() {
    @Override
    protected void updateItem(
            javafx.collections.ObservableList<String> item,
            boolean empty
    ) {
        super.updateItem(item, empty);

        if (empty) {
            setStyle("");
        } else if (getIndex() % 2 == 0) {
            setStyle("-fx-background-color: #f8fafc;");
        } else {
            setStyle("-fx-background-color: white;");
        }
    }
});
        content.getChildren().addAll(
        welcome,
        browseButton,
        selectedFileLabel,
        analysisStatusLabel,
        progressLabel,
        progressContainer,
        actionButtons,
        modeLabel,
        modeComboBox,
        threadLabel,
        threadComboBox,
        summaryCards
);
// Analysis Results Section
Label resultsTitle = new Label("Analysis Results");
resultsTitle.setFont(Font.font("Arial", 20));
resultsTitle.setTextFill(Color.web("#172554"));

Label resultsCountLabel = new Label("Showing 0 results");
resultsCountLabel.setFont(Font.font("Arial", 12));
resultsCountLabel.setTextFill(Color.web("#64748b"));
filteredData.addListener(
        (javafx.collections.ListChangeListener<ObservableList<String>>) change -> {
            resultsCountLabel.setText(
                    "Showing " + filteredData.size() + " results"
            );
        }
);
HBox searchContainer = new HBox(10);
searchContainer.setAlignment(Pos.CENTER_LEFT);
searchContainer.getChildren().addAll(
        searchField,
        clearSearchButton,
        clearResultsButton,
        exportButton
);
content.getChildren().addAll(
        resultsTitle,
        resultsCountLabel,
        searchContainer,
        resultsTable
);
Label performanceTitle = new Label("Performance Monitoring");
performanceTitle.setFont(Font.font("Arial", 20));
performanceTitle.setTextFill(Color.web("#172554"));
HBox performanceCards = new HBox(15);
performanceCards.setAlignment(Pos.CENTER_LEFT);

VBox serialPerformanceCard = createSummaryCard(
        "Serial Execution Time",
        "Not measured"
);
performanceCards.getChildren().add(serialPerformanceCard);
VBox parallelPerformanceCard = createSummaryCard(
        "CPU Parallel Execution Time",
        "Not measured"
);
performanceCards.getChildren().add(parallelPerformanceCard);
VBox cudaPerformanceCard = createSummaryCard(
        "CUDA Execution Time",
        "Not measured"
);
performanceCards.getChildren().add(cudaPerformanceCard);
VBox speedupPerformanceCard = createSummaryCard(
        "Parallel Speedup",
        "Not measured"
);
performanceCards.getChildren().add(speedupPerformanceCard);
CategoryAxis xAxis = new CategoryAxis();
xAxis.setLabel("Processing Mode");
NumberAxis yAxis = new NumberAxis();
yAxis.setLabel("Execution Time (ms)");
performanceChart = new BarChart<>(xAxis, yAxis);
performanceChart.setTitle("Execution Time Comparison");
performanceChart.setLegendVisible(false);
performanceChart.setPrefHeight(300);
performanceChart.setCategoryGap(40);
performanceChart.getData().clear();
content.getChildren().addAll(
        performanceTitle,
        performanceCards
);
content.getChildren().add(performanceChart);
Label chartInfoLabel = new Label(
        "Execution time results will appear here after backend integration."
);
chartInfoLabel.setFont(Font.font("Arial", 12));
chartInfoLabel.setTextFill(Color.web("#64748b"));
content.getChildren().add(chartInfoLabel);
        // Header
        VBox header = new VBox(8);
        header.getChildren().addAll(title, subtitle);
        root.setTop(header);
        ScrollPane scrollPane = new ScrollPane();
        scrollPane.setContent(content);
        scrollPane.setFitToWidth(true);
        scrollPane.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scrollPane.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);

root.setCenter(scrollPane);
        // Create scene
        Scene scene = new Scene(root, 1100, 700);
        stage.setTitle("Parallel Cybersecurity Log Analyzer");
        stage.setScene(scene);
        stage.setMinWidth(850);
        stage.setMinHeight(600);
        stage.show();
    }
    public static void main(String[] args) {
        launch(args);
    }
}



