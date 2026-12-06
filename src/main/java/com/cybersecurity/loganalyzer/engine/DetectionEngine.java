```java
package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import java.util.ArrayList;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Set;

/**
 * Analyzes login records and detects suspicious cybersecurity activities.
 *
 * Applies configurable detection rules to identify repeated account
 * failures, repeated IP failures, multiple usernames from one IP,
 * rapid login attempts, and successful logins following failures.
 *
 * Generates security alerts and identifies suspicious IP addresses
 * based on the configured thresholds and time windows.
 */
public class DetectionEngine {

    private final DetectionConfig config;

    public DetectionEngine(DetectionConfig config) {
        if (config == null) {
            throw new IllegalArgumentException(
                    "Detection configuration cannot be null.");
        }

        this.config = config;
    }

    public AnalysisResult analyze(List<LogEntry> entries) {

        if (entries == null) {
            throw new IllegalArgumentException(
                    "Log entries cannot be null.");
        }

        long startTime = System.nanoTime();

        int totalEntries = entries.size();
        int failedLogins = 0;
        int successfulLogins = 0;

        List<Alert> alerts = new ArrayList<>();
        List<String> suspiciousIps = new ArrayList<>();

        for (LogEntry entry : entries) {

            if (entry