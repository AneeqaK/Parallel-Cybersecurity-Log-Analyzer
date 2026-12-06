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
    detectRepeatedIpFailures(entries, alerts);
    detectMultipleUsernames(entries, alerts);
    detectRapidAttempts(entries, alerts);
    detectSuccessAfterFailures(entries, alerts);
    // Collect unique suspicious IP addresses from generated alerts
for (Alert alert : alerts) {

    String sourceIp = alert.getSourceIp();

    if (sourceIp != null
            && !sourceIp.isBlank()
            && !suspiciousIps.contains(sourceIp)) {

        suspiciousIps.add(sourceIp);
    }
}
    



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

    // Group failed logins by username
    for (LogEntry entry : entries) {

        if (entry.isFailed()) {

            String username = entry.getUsername();

            accountFailures.putIfAbsent(
                    username, new ArrayList<>());

            accountFailures.get(username).add(entry);
        }
    }

    // Check each account separately
    for (Map.Entry<String, List<LogEntry>> account
            : accountFailures.entrySet()) {

        List<LogEntry> failures = account.getValue();

        failures.sort(
                Comparator.comparing(LogEntry::getTimestamp));

        boolean alertGenerated = false;

        for (int start = 0; start < failures.size(); start++) {

            LocalDateTime windowStart =
                    failures.get(start).getTimestamp();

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
            }

            if (count >= threshold && !alertGenerated) {

                addUniqueAlert(alerts, new Alert(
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




private void detectRepeatedIpFailures(
        List<LogEntry> entries,
        List<Alert> alerts) {

    int threshold = config.getIpFailureThreshold();
    long windowMinutes = config.getIpFailureWindowMinutes();

    Map<String, List<LogEntry>> ipFailures = new HashMap<>();

    // Group failed logins by IP address
    for (LogEntry entry : entries) {

        if (entry.isFailed()) {

            String sourceIp = entry.getSourceIp();

            ipFailures.putIfAbsent(sourceIp, new ArrayList<>());

            ipFailures.get(sourceIp).add(entry);
        }
    }

    // Check each IP address
    for (Map.Entry<String, List<LogEntry>> ip
            : ipFailures.entrySet()) {

        List<LogEntry> failures = ip.getValue();

        failures.sort(Comparator.comparing(LogEntry::getTimestamp));

        boolean alertGenerated = false;

        for (int start = 0; start < failures.size(); start++) {

            LocalDateTime windowStart = failures.get(start).getTimestamp();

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
            }

            if (count >= threshold && !alertGenerated) {

                addUniqueAlert(alerts, new Alert(
                        "IP_FAILURES",
                        Alert.HIGH,
                        ip.getKey(),
                        failures.get(start).getUsername(),
                        "Repeated failed login attempts detected from this IP.",
                        count
                ));

                alertGenerated = true;
            }
        }
    }
}
private void detectMultipleUsernames(
        List<LogEntry> entries,
        List<Alert> alerts) {

    int threshold = config.getMultipleUsernameThreshold();
    long windowMinutes = config.getMultipleUsernameWindowMinutes();

    Map<String, List<LogEntry>> ipEntries = new HashMap<>();

    for (LogEntry entry : entries) {

        String sourceIp = entry.getSourceIp();

        ipEntries.putIfAbsent(sourceIp, new ArrayList<>());

        ipEntries.get(sourceIp).add(entry);
    }

    for (Map.Entry<String, List<LogEntry>> ip
            : ipEntries.entrySet()) {

        List<LogEntry> records = ip.getValue();

        records.sort(Comparator.comparing(LogEntry::getTimestamp));

        boolean alertGenerated = false;

        for (int start = 0; start < records.size(); start++) {

            LocalDateTime windowStart = records.get(start).getTimestamp();

            Set<String> usernames = new HashSet<>();

            for (int end = start; end < records.size(); end++) {

                long minutesElapsed = Duration.between(
                        windowStart,
                        records.get(end).getTimestamp()
                ).toMinutes();

                if (minutesElapsed <= windowMinutes) {

                    usernames.add(records.get(end).getUsername());

                } else {
                    break;
                }
            }

            if (usernames.size() >= threshold && !alertGenerated) {

                addUniqueAlert(alerts, new Alert(
                        "MULTIPLE_USERNAMES",
                        Alert.HIGH,
                        ip.getKey(),
                        records.get(start).getUsername(),
                        "Multiple usernames detected from one IP address.",
                        usernames.size()
                ));

                alertGenerated = true;
            }
        }
    }
}
private void detectRapidAttempts(
        List<LogEntry> entries,
        List<Alert> alerts) {
            int threshold = config.getRapidAttemptThreshold();
long windowMinutes = config.getRapidAttemptWindowMinutes();

Map<String, List<LogEntry>> ipAttempts = new HashMap<>();
for (LogEntry entry : entries) {

    String sourceIp = entry.getSourceIp();

    ipAttempts.putIfAbsent(sourceIp, new ArrayList<>());

    ipAttempts.get(sourceIp).add(entry);
}
for (Map.Entry<String, List<LogEntry>> ip
        : ipAttempts.entrySet()) {

    List<LogEntry> attempts = ip.getValue();

    attempts.sort(Comparator.comparing(LogEntry::getTimestamp));
    
    boolean alertGenerated = false;

for (int start = 0; start < attempts.size(); start++) {

    LocalDateTime windowStart = attempts.get(start).getTimestamp();

    int count = 0;
    for (int end = start; end < attempts.size(); end++) {

    long minutesElapsed = Duration.between(
            windowStart,
            attempts.get(end).getTimestamp()
    ).toMinutes();

    if (minutesElapsed <= windowMinutes) {
        count++;
    } else {
        break;
    }

}
if (count >= threshold && !alertGenerated) {

    addUniqueAlert(alerts, new Alert(
            "RAPID_ATTEMPTS",
            Alert.HIGH,
            ip.getKey(),
            attempts.get(start).getUsername(),
            "Rapid login attempts detected from one IP address.",
            count
    ));

    alertGenerated = true;
}
    

}

}

}
private void detectSuccessAfterFailures(
        List<LogEntry> entries,
        List<Alert> alerts) {

    int threshold = config.getSuccessAfterFailureThreshold();
    long windowMinutes = config.getSuccessAfterFailureWindowMinutes();

    Map<String, List<LogEntry>> accountEntries = new HashMap<>();

    // Group log entries by username
    for (LogEntry entry : entries) {
        String username = entry.getUsername();

        accountEntries.putIfAbsent(username, new ArrayList<>());
        accountEntries.get(username).add(entry);
    }

    // Check each account separately
    for (Map.Entry<String, List<LogEntry>> account
            : accountEntries.entrySet()) {

        List<LogEntry> records = account.getValue();

        records.sort(Comparator.comparing(LogEntry::getTimestamp));

        Set<String> alertedSources = new HashSet<>();

        for (int i = 0; i < records.size(); i++) {

            LogEntry currentEntry = records.get(i);

            if (currentEntry.isSuccessful()) {

                String sourceIp = currentEntry.getSourceIp();

                int failedCount = 0;

                // Check earlier failed attempts
                for (int j = i - 1; j >= 0; j--) {

                    LogEntry previousEntry = records.get(j);

                    long minutesElapsed = Duration.between(
                            previousEntry.getTimestamp(),
                            currentEntry.getTimestamp()
                    ).toMinutes();

                    if (minutesElapsed > windowMinutes) {
                        break;
                    }

                    if (previousEntry.isFailed()
                            && previousEntry.getSourceIp().equals(sourceIp)) {

                        failedCount++;
                    }
                }

                // Generate alert if threshold is reached
                if (failedCount >= threshold
                        && !alertedSources.contains(sourceIp)) {

                    addUniqueAlert(alerts, new Alert(
                            "SUCCESS_AFTER_FAILURES",
                            Alert.HIGH,
                            sourceIp,
                            account.getKey(),
                            "Successful login detected after repeated failed attempts.",
                            failedCount
                    ));

                    alertedSources.add(sourceIp);
                }
            }
        }
    }
}
/**
 * Adds an alert only if an equivalent alert does not already exist.
 */
private void addUniqueAlert(List<Alert> alerts, Alert newAlert) {

    for (Alert existingAlert : alerts) {

        if (existingAlert.getRuleId().equals(newAlert.getRuleId())
                && existingAlert.getSourceIp().equals(newAlert.getSourceIp())
                && existingAlert.getUsername().equals(newAlert.getUsername())) {

            return;
        }
    }

    alerts.add(newAlert);
}

}

