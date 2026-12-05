package com.cybersecurity.loganalyzer.engine;
import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
public class DetectionEngineTest {

    private final DetectionConfig config =
            DetectionConfig.defaultConfig();

    private final DetectionEngine engine =
            new DetectionEngine(config);
    @Test
void shouldDetectRepeatedAccountFailures() {

    List<LogEntry> entries = List.of(
            new LogEntry(
        Instant.parse("2026-12-04T10:00:00Z"),
        "192.168.1.10",
        "admin",
        LogEntry.FAILED,
        null
),
            new LogEntry(
                    Instant.parse("2026-12-04T10:01:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:02:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:03:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:04:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            )
    );

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.hasAlerts());

    assertTrue(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("ACCOUNT_FAILURES")
            ));
}
@Test
void shouldNotDetectAccountFailuresBelowThreshold() {

    List<LogEntry> entries = List.of(
            new LogEntry(
                    Instant.parse("2026-12-04T10:00:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:01:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:02:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:03:00Z"),
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    null
            )
    );

    AnalysisResult result = engine.analyze(entries);

    assertFalse(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("ACCOUNT_FAILURES")
            ));
}

}