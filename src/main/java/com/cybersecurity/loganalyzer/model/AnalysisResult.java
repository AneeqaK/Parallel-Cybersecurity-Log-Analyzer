```java
package com.cybersecurity.loganalyzer.model;

import java.util.List;

/**
 * Stores the complete result of a cybersecurity log analysis.
 *
 * Contains the analysis engine name, total login entries,
 * successful and failed login counts, generated alerts,
 * suspicious IP addresses, processing time, and execution status.
 *
 * Provides methods to access analysis information and check
 * whether security alerts or suspicious IP addresses exist.
 */
public class AnalysisResult {

    private String engineName;
    private int totalEntries;
    private int failedLogins;
    private int successfulLogins;
    private List<Alert> alerts;
    private List<String> suspiciousIps;
    private long processingTimeNanos;
    private String status;
    private String message;

    public AnalysisResult(String engineName, int totalEntries,
                          int failedLogins, int successfulLogins,
                          List<Alert> alerts, List<String> suspiciousIps,
                          long processingTimeNanos, String status,
                          String message) {

        if (engineName == null || engineName.isBlank()) {
            throw new IllegalArgumentException("Engine name cannot be empty.");
        }

        if (totalEntries < 0) {
            throw new IllegalArgumentException("Total entries cannot be negative.");
        }

        if (failedLogins < 0) {
            throw new IllegalArgumentException("Failed logins cannot be negative.");
        }

        if (successfulLogins < 0) {
            throw new IllegalArgumentException("Successful logins cannot be negative.");
        }

        if (processingTimeNanos < 0) {
            throw new IllegalArgumentException("Processing time cannot be negative.");
        }

        if ((long) failedLogins + successfulLogins > totalEntries) {
            throw new IllegalArgumentException(
                    "Login counts cannot exceed total entries."
            );
        }

        if (status == null || status.isBlank()) {
            throw new IllegalArgumentException("Status cannot be empty.");
        }

        this.engineName = engineName.trim();
        this.totalEntries = totalEntries;
        this.failedLogins = failedLogins;
        this.successfulLogins = successfulLogins;
        this.alerts = alerts == null ? List.of() : List.copyOf(alerts);
        this.suspiciousIps = suspiciousIps == null
                ? List.of()
                : List.copyOf(suspiciousIps);
        this.processingTimeNanos = processingTimeNanos;
        this.status = status.trim().toUpperCase();
        this.message = message;
    }

    public String getEngineName() {
        return engineName;
    }

    public int getTotalEntries() {
        return totalEntries;
    }

    public int getFailedLogins() {
        return failedLogins;
    }

    public int getSuccessfulLogins() {
        return successfulLogins;
    }

    public List<Alert> getAlerts() {
        return alerts;
    }

    public List<String> getSuspiciousIps() {
        return suspiciousIps;
    }

    public long getProcessingTimeNanos() {
        return processingTimeNanos;
    }

    public String getStatus() {
        return status;
    }

    public String getMessage() {
        return message;
    }

    public boolean hasAlerts() {
        return alerts != null && !alerts.isEmpty();
    }

    public boolean hasSuspiciousIps() {
        return suspiciousIps != null && !suspiciousIps.isEmpty();
    }
}
```