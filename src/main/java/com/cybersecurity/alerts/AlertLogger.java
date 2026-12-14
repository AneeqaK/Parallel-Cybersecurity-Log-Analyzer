package com.cybersecurity.alerts;

import com.cybersecurity.ai.AiInsight;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Appends a record of every scan that produced alerts to a log file
 * (default: reports/alerts.log) so alerts persist after the GUI closes.
 */
public class AlertLogger {

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final Path logFile;

    public AlertLogger() {
        this(Path.of("reports", "alerts.log"));
    }

    public AlertLogger(Path logFile) {
        this.logFile = logFile;
    }

    public Path getLogFile() {
        return logFile;
    }

    /** Writes the alerts of one scan. Returns false (never throws) if writing fails. */
    public synchronized boolean log(String sourceFileName, AnalysisResult result, AiInsight insight) {
        if (result == null || !result.hasAlerts()) {
            return true;
        }
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(LocalDateTime.now().format(FMT)).append("] ")
          .append("SCAN file=").append(clean(sourceFileName))
          .append(" entries=").append(result.getTotalEntries())
          .append(" alerts=").append(result.getAlerts().size())
          .append(" suspiciousIps=").append(result.getSuspiciousIps().size());
        if (insight != null) {
            sb.append(" risk=").append(insight.getRiskLevel());
        }
        sb.append(System.lineSeparator());
        for (Alert a : result.getAlerts()) {
            sb.append("  ALERT ").append(a.getSeverity())
              .append(" rule=").append(a.getRuleId())
              .append(" ip=").append(clean(a.getSourceIp()))
              .append(" user=").append(clean(a.getUsername()))
              .append(" count=").append(a.getEventCount())
              .append(System.lineSeparator());
        }
        try {
            Path parent = logFile.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Files.writeString(logFile, sb.toString(), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /** Prevents log-injection through newlines in attacker-controlled fields. */
    private static String clean(String s) {
        return s == null ? "" : s.replaceAll("[\\r\\n\\t]+", " ");
    }
}
