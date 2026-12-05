
package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class DetectionEngineIntegrationTest {

    private final DetectionEngine engine =
            new DetectionEngine(DetectionConfig.defaultConfig());

    @Test
    void shouldAnalyzeLoginRecordsAndGenerateAccountAlert() {

        List<LogEntry> entries = new ArrayList<>();
        Instant start = Instant.parse("2026-12-04T10:00:00Z");

        for (int i = 0; i < 5; i++) {
            entries.add(new LogEntry(
                    start.plusSeconds(i * 60),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    "Failed login"
            ));
        }

        AnalysisResult result = engine.analyze(entries);

        assertEquals(5, result.getTotalEntries());
        assertEquals(5, result.getFailedLogins());
        assertTrue(result.hasAlerts());

        assertTrue(result.getAlerts().stream()
                .anyMatch(alert ->
                        "ACCOUNT_FAILURES".equals(alert.getRuleId())));

        assertTrue(result.getSuspiciousIps()
                .contains("192.168.1.10"));
    }

    @Test
    void shouldDetectIpFailuresAcrossMultipleAccounts() {

        List<LogEntry> entries = new ArrayList<>();
        Instant start = Instant.parse("2026-12-04T10:00:00Z");

        for (int i = 0; i < 10; i++) {
            entries.add(new LogEntry(
                    start.plusSeconds(i * 30),
                    "192.168.1.20",
                    "user" + i,
                    LogEntry.FAILED,
                    "Failed login"
            ));
        }

        AnalysisResult result = engine.analyze(entries);

        assertEquals(10, result.getFailedLogins());

        assertTrue(result.getAlerts().stream()
                .anyMatch(alert ->
                        "IP_FAILURES".equals(alert.getRuleId())));
    }

    @Test
    void shouldCountSuccessfulAndFailedEventsTogether() {

        Instant start = Instant.parse("2026-12-04T10:00:00Z");

        List<LogEntry> entries = List.of(
                new LogEntry(start, "192.168.1.30",
                        "admin", LogEntry.SUCCESS, "Login successful"),

                new LogEntry(start.plusSeconds(60), "192.168.1.30",
                        "admin", LogEntry.FAILED, "Login failed"),

                new LogEntry(start.plusSeconds(120), "192.168.1.30",
                        "guest", LogEntry.SUCCESS, "Login successful")
        );

        AnalysisResult result = engine.analyze(entries);

        assertEquals(3, result.getTotalEntries());
        assertEquals(2, result.getSuccessfulLogins());
        assertEquals(1, result.getFailedLogins());
    }

    @Test
    void shouldGenerateSuccessAfterFailuresAlert() {

        Instant start = Instant.parse("2026-12-04T10:00:00Z");

        List<LogEntry> entries = new ArrayList<>();

        for (int i = 0; i < 3; i++) {
            entries.add(new LogEntry(
                    start.plusSeconds(i * 60),
                    "192.168.1.40",
                    "admin",
                    LogEntry.FAILED,
                    "Failed login"
            ));
        }

        entries.add(new LogEntry(
                start.plusSeconds(240),
                "192.168.1.40",
                "admin",
                LogEntry.SUCCESS,
                "Successful login"
        ));

        AnalysisResult result = engine.analyze(entries);

        assertTrue(result.getAlerts().stream()
                .anyMatch(alert ->
                        "SUCCESS_AFTER_FAILURES".equals(alert.getRuleId())));
    }

    @Test
    void shouldReturnSuccessfulAnalysisForNormalLogin() {

        LogEntry entry = new LogEntry(
                Instant.parse("2026-12-04T10:00:00Z"),
                "192.168.1.50",
                "normaluser",
                LogEntry.SUCCESS,
                "Normal successful login"
        );

        AnalysisResult result = engine.analyze(List.of(entry));

        assertEquals("DETECTION_ENGINE", result.getEngineName());
        assertEquals("SUCCESS", result.getStatus());
        assertEquals(1, result.getSuccessfulLogins());
        assertFalse(result.hasAlerts());
        assertTrue(result.getSuspiciousIps().isEmpty());
    }
}
