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
import java.time.Instant;

import java.util.Comparator;
/**
 * Implements cybersecurity detection rules
 * for identifying suspicious login activities.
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

        if (entry == null) {
            throw new IllegalArgumentException(
                    "Log entries cannot contain null values.");
        }

        if (entry.isFailed()) {
            failedLogins++;
        }

        if (entry.isSuccessful()) {
            successfulLogins++;
        }
    }
    detectRepeatedAccountFailures(entries, alerts);
    long processingTime = System.nanoTime() - startTime;

    return new AnalysisResult(
            "DETECTION_ENGINE",
            totalEntries,
            failedLogins,
            successfulLogins,
           alerts,
           suspiciousIps,
            processingTime,
            "SUCCESS",
            "Log analysis completed successfully."
    );
}
private void detectRepeatedAccountFailures(
        List<LogEntry> entries,
        List<Alert> alerts) {
            int threshold = config.getAccountFailureThreshold();
            long windowMinutes = config.getAccountFailureWindowMinutes();
            Map<String, List<LogEntry>> accountFailures = new HashMap<>();
            for (LogEntry entry : entries) {
                if (entry.isFailed()) {
                    String username = entry.getUsername();
                    accountFailures.putIfAbsent(username, new ArrayList<>());
                    accountFailures.get(username).add(entry);

}

}
for (Map.Entry<String, List<LogEntry>> account
        : accountFailures.entrySet()) {

    List<LogEntry> failures = account.getValue();
    failures.sort(Comparator.comparing(LogEntry::getTimestamp));
    boolean alertGenerated = false;
    for (int start = 0; start < failures.size(); start++) {

    Instant windowStart = failures.get(start).getTimestamp();
    int count = 0;

    for (int end = start; end < failures.size(); end++) {
        long minutesElapsed = Duration.between(
        windowStart,
        failures.get(end).getTimestamp()
).toMinutes();

if (minutesElapsed <= windowMinutes) {

    count++;

} else {

    break;

}
if (count >= threshold && !alertGenerated) {
    alerts.add(new Alert(
        "ACCOUNT_FAILURES",
        Alert.HIGH,
        failures.get(start).getSourceIp(),
        account.getKey(),
        "Repeated failed login attempts detected for this account.",
        count
));
alertGenerated = true;

}

}
}


}

}

}