
package com.cybersecurity.detection;

import com.cybersecurity.loganalyzer.model.LogEntry;

import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class DetectionEngine {

    public Set<LogEntry> detectSuspiciousAttempts(
            List<LogEntry> records) {

        Map<String, List<LogEntry>> failedAttempts = new HashMap<>();

        // Group failed login attempts by IP address
        for (LogEntry entry : records) {

            if (entry.getStatus().equalsIgnoreCase("FAILED")) {

                failedAttempts
                        .computeIfAbsent(
                                entry.getSourceIp(),
                                ip -> new ArrayList<>()
                        )
                        .add(entry);
            }
        }

        Set<LogEntry> suspiciousRecords = new HashSet<>();

        // Check each IP address separately
        for (List<LogEntry> attempts : failedAttempts.values()) {

            attempts.sort(
                    Comparator.comparing(LogEntry::getTimestamp)
            );

            int left = 0;

            for (int right = 0; right < attempts.size(); right++) {

                // Keep attempts within an exact 5-minute window
                while (Duration.between(
                        attempts.get(left).getTimestamp(),
                        attempts.get(right).getTimestamp()
                ).compareTo(Duration.of(5, ChronoUnit.MINUTES)) > 0) {

                    left++;
                }

                // Three or more failures indicate suspicious activity
                if (right - left + 1 >= 3) {

                    for (int i = left; i <= right; i++) {
                        suspiciousRecords.add(attempts.get(i));
                    }
                }
            }
        }

        return suspiciousRecords;
    }
}
