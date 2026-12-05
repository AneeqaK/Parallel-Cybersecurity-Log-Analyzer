
package com.cybersecurity.detection;

import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.LogReadResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

public class DetectionEngineTestRunner {

    public static void main(String[] args) {

        // Read the test CSV file
        LogReader reader = new LogReader();

        LogReadResult result = reader.readFile(
                Path.of("test-data/detection-test.csv")
        );

        List<LogEntry> records = result.getValidRecords();

        // Run suspicious login detection
        DetectionEngine engine = new DetectionEngine();

        Set<LogEntry> suspiciousRecords =
                engine.detectSuspiciousAttempts(records);

        // Display test results
        System.out.println("Total Valid Logs: " + records.size());

        System.out.println(
                "Rejected Logs: " + result.getTotalRejectedRecords()
        );

        System.out.println(
                "Suspicious Login Attempts: "
                        + suspiciousRecords.size()
        );

        System.out.println("\nSuspicious Records:");

        for (LogEntry entry : suspiciousRecords) {

            System.out.println(
                    entry.getTimestamp()
                            + " | "
                            + entry.getSourceIp()
                            + " | "
                            + entry.getUsername()
                            + " | "
                            + entry.getStatus()
            );
        }
    }
}
