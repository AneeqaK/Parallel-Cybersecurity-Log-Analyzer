
package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.LogEntry;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class DetectionDemo {

    public static void main(String[] args) {

        System.out.println("==========================================");
        System.out.println(" PARALLEL CYBERSECURITY LOG ANALYZER");
        System.out.println(" MODULE 02 - DETECTION ENGINE");
        System.out.println("==========================================");

        List<LogEntry> records = new ArrayList<>();

        LocalDateTime startTime =
                LocalDateTime.parse("2026-12-05T10:00:00");

        // Ten failed login attempts from one IP
        String[] usernames = {
            "admin", "admin", "admin", "admin", "admin",
            "admin", "alice", "bob", "charlie", "david"
        };

        for (int i = 0; i < usernames.length; i++) {

            records.add(new LogEntry(
                    startTime.plusSeconds(i),
                    "192.168.1.10",
                    usernames[i],
                    LogEntry.FAILED,
                    "Failed login attempt for " + usernames[i]
            ));
        }

        // Successful login after repeated failures
        records.add(new LogEntry(
                startTime.plusSeconds(120),
                "192.168.1.10",
                "admin",
                LogEntry.SUCCESS,
                "Successful login for admin"
        ));

        System.out.println("\nINPUT LOGIN RECORDS");
        System.out.println("------------------------------------------");

        for (LogEntry entry : records) {
            System.out.println(
                    entry.getTimestamp()
                    + " | IP: " + entry.getSourceIp()
                    + " | User: " + entry.getUsername()
                    + " | Status: " + entry.getStatus()
            );
        }

        // Create and execute detection engine
        DetectionConfig config = DetectionConfig.defaultConfig();

        DetectionEngine engine = new DetectionEngine(config);

        AnalysisResult result = engine.analyze(records);

        System.out.println("\nLOGIN STATISTICS");
        System.out.println("------------------------------------------");
        System.out.println("Engine: " + result.getEngineName());
        System.out.println("Total Records: " + result.getTotalEntries());
        System.out.println("Failed Logins: " + result.getFailedLogins());
        System.out.println("Successful Logins: " + result.getSuccessfulLogins());

        System.out.println("\nSECURITY ALERTS");
        System.out.println("------------------------------------------");

        if (result.hasAlerts()) {
            for (Alert alert : result.getAlerts()) {
                System.out.println(alert);
            }
        } else {
            System.out.println("No security alerts detected.");
        }

        System.out.println("\nSUSPICIOUS IP ADDRESSES");
        System.out.println("------------------------------------------");

        if (result.hasSuspiciousIps()) {
            for (String ip : result.getSuspiciousIps()) {
                System.out.println(ip);
            }
        } else {
            System.out.println("No suspicious IP addresses found.");
        }

        System.out.println("\nPROCESSING INFORMATION");
        System.out.println("------------------------------------------");
        System.out.println(
                "Processing Time: "
                + result.getProcessingTimeNanos()
                + " nanoseconds"
        );
        System.out.println(
                "Processing Time: "
                + (result.getProcessingTimeNanos() / 1_000_000.0)
                + " milliseconds"
        );

        System.out.println("\nFINAL RESULT");
        System.out.println("------------------------------------------");
        System.out.println("Status: " + result.getStatus());
        System.out.println("Message: " + result.getMessage());
        System.out.println("Total Alerts: " + result.getAlerts().size());

        System.out.println("\n==========================================");
        System.out.println(" MODULE 02 EXECUTION COMPLETED");
        System.out.println("==========================================");
    }
}
