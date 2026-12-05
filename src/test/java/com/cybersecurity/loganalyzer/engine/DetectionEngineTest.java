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
@Test
void shouldDetectRepeatedIpFailures() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.20", "user1", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:01:00Z"), "192.168.1.20", "user2", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:02:00Z"), "192.168.1.20", "user3", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:03:00Z"), "192.168.1.20", "user4", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:04:00Z"), "192.168.1.20", "user5", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:05:00Z"), "192.168.1.20", "user6", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:06:00Z"), "192.168.1.20", "user7", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:07:00Z"), "192.168.1.20", "user8", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:08:00Z"), "192.168.1.20", "user9", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:09:00Z"), "192.168.1.20", "user10", LogEntry.FAILED, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("IP_FAILURES")
            ));
}
@Test
void shouldNotDetectIpFailuresBelowThreshold() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.30", "user1", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:01:00Z"), "192.168.1.30", "user2", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:02:00Z"), "192.168.1.30", "user3", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:03:00Z"), "192.168.1.30", "user4", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:04:00Z"), "192.168.1.30", "user5", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:05:00Z"), "192.168.1.30", "user6", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:06:00Z"), "192.168.1.30", "user7", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:07:00Z"), "192.168.1.30", "user8", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:08:00Z"), "192.168.1.30", "user9", LogEntry.FAILED, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertFalse(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("IP_FAILURES")
            ));
}
@Test
void shouldDetectMultipleUsernamesFromSameIp() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.40", "user1", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:01:00Z"), "192.168.1.40", "user2", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:02:00Z"), "192.168.1.40", "user3", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:03:00Z"), "192.168.1.40", "user4", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:04:00Z"), "192.168.1.40", "user5", LogEntry.FAILED, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("MULTIPLE_USERNAMES")
            ));
}
@Test
void shouldNotDetectMultipleUsernamesBelowThreshold() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.50", "user1", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:01:00Z"), "192.168.1.50", "user2", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:02:00Z"), "192.168.1.50", "user3", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:03:00Z"), "192.168.1.50", "user4", LogEntry.FAILED, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertFalse(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("MULTIPLE_USERNAMES")
            ));
}
@Test
void shouldDetectRapidLoginAttempts() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.60", "user1", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:05Z"), "192.168.1.60", "user2", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:10Z"), "192.168.1.60", "user3", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:15Z"), "192.168.1.60", "user4", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:20Z"), "192.168.1.60", "user5", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:25Z"), "192.168.1.60", "user6", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:30Z"), "192.168.1.60", "user7", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:35Z"), "192.168.1.60", "user8", LogEntry.FAILED, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("RAPID_ATTEMPTS")
            ));
}
@Test
void shouldNotDetectRapidLoginAttemptsBelowThreshold() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.70", "user1", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:05Z"), "192.168.1.70", "user2", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:10Z"), "192.168.1.70", "user3", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:15Z"), "192.168.1.70", "user4", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:20Z"), "192.168.1.70", "user5", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:25Z"), "192.168.1.70", "user6", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:00:30Z"), "192.168.1.70", "user7", LogEntry.FAILED, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertFalse(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("RAPID_ATTEMPTS")
            ));
}
@Test
void shouldDetectSuccessAfterRepeatedFailures() {

    List<LogEntry> entries = List.of(
            new LogEntry(Instant.parse("2026-12-04T10:00:00Z"), "192.168.1.80", "admin", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:01:00Z"), "192.168.1.80", "admin", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:02:00Z"), "192.168.1.80", "admin", LogEntry.FAILED, null),
            new LogEntry(Instant.parse("2026-12-04T10:03:00Z"), "192.168.1.80", "admin", LogEntry.SUCCESS, null)
    );

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("SUCCESS_AFTER_FAILURES")
            ));
}
@Test
void shouldNotDetectSuccessAfterFailuresBelowThreshold() {

    List<LogEntry> entries = List.of(
            new LogEntry(
                    Instant.parse("2026-12-04T10:00:00Z"),
                    "192.168.1.90",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:01:00Z"),
                    "192.168.1.90",
                    "admin",
                    LogEntry.FAILED,
                    null
            ),
            new LogEntry(
                    Instant.parse("2026-12-04T10:02:00Z"),
                    "192.168.1.90",
                    "admin",
                    LogEntry.SUCCESS,
                    null
            )
    );

    AnalysisResult result = engine.analyze(entries);

    assertFalse(result.getAlerts().stream()
            .anyMatch(alert ->
                    alert.getRuleId().equals("SUCCESS_AFTER_FAILURES")
            ));
}
@Test
void shouldRejectNullEntriesList() {

    assertThrows(
            IllegalArgumentException.class,
            () -> engine.analyze(null)
    );
}
@Test
void shouldRejectNullLogEntry() {

    List<LogEntry> entries = new java.util.ArrayList<>();

    entries.add(
            new LogEntry(
                    Instant.parse("2026-12-04T10:00:00Z"),
                    "192.168.1.100",
                    "admin",
                    LogEntry.FAILED,
                    null
            )
    );

    entries.add(null);

    assertThrows(
            IllegalArgumentException.class,
            () -> engine.analyze(entries)
    );
}

    @Test
    void shouldAnalyzeEmptyLogList() {
        AnalysisResult result = engine.analyze(List.of());

        assertEquals(0, result.getTotalEntries());
        assertEquals(0, result.getFailedLogins());
        assertEquals(0, result.getSuccessfulLogins());
        assertTrue(result.getAlerts().isEmpty());
    }

    @Test
    void shouldCountSuccessfulAndFailedLogins() {
        List<LogEntry> entries = List.of(
                new LogEntry(
                        Instant.parse("2026-12-05T10:00:00Z"),
                        "192.168.1.10", "admin",
                        LogEntry.FAILED, null
                ),
                new LogEntry(
                        Instant.parse("2026-12-05T10:01:00Z"),
                        "192.168.1.11", "user1",
                        LogEntry.SUCCESS, null
                )
        );

        AnalysisResult result = engine.analyze(entries);

        assertEquals(2, result.getTotalEntries());
        assertEquals(1, result.getFailedLogins());
        assertEquals(1, result.getSuccessfulLogins());
    }

    @Test
    void shouldNotGenerateAlertForSingleSuccessfulLogin() {
        List<LogEntry> entries = List.of(
                new LogEntry(
                        Instant.parse("2026-12-05T10:00:00Z"),
                        "192.168.1.10", "admin",
                        LogEntry.SUCCESS, null
                )
        );

        AnalysisResult result = engine.analyze(entries);

        assertTrue(result.getAlerts().isEmpty());
    }

    @Test
    void shouldNotGenerateAlertForSingleFailedLogin() {
        List<LogEntry> entries = List.of(
                new LogEntry(
                        Instant.parse("2026-12-05T10:00:00Z"),
                        "192.168.1.10", "admin",
                        LogEntry.FAILED, null
                )
        );

        AnalysisResult result = engine.analyze(entries);

        assertTrue(result.getAlerts().isEmpty());
    }

    @Test
    void shouldRejectNullDetectionConfig() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionEngine(null));
    }

    @Test
    void shouldReturnDetectionEngineName() {
        DetectionEngine engine =
                new DetectionEngine(DetectionConfig.defaultConfig());

        AnalysisResult result = engine.analyze(List.of());

        assertEquals("DETECTION_ENGINE", result.getEngineName());
    }

    @Test
    void shouldReturnNonEmptyAnalysisStatus() {
        DetectionEngine engine =
                new DetectionEngine(DetectionConfig.defaultConfig());

        AnalysisResult result = engine.analyze(List.of());

        assertNotNull(result.getStatus());
        assertFalse(result.getStatus().isBlank());
    }

    @Test
    void shouldRecordNonNegativeProcessingTime() {
        DetectionEngine engine =
                new DetectionEngine(DetectionConfig.defaultConfig());

        AnalysisResult result = engine.analyze(List.of());

        assertTrue(result.getProcessingTimeNanos() >= 0);
    }

    @Test
    void shouldPreserveTotalNumberOfLogEntries() {
        DetectionEngine engine =
                new DetectionEngine(DetectionConfig.defaultConfig());

        List<LogEntry> entries = List.of(
                new LogEntry(
                        Instant.parse("2026-12-05T10:00:00Z"),
                        "192.168.1.10", "admin",
                        LogEntry.FAILED, null
                ),
                new LogEntry(
                        Instant.parse("2026-12-05T10:01:00Z"),
                        "192.168.1.11", "user1",
                        LogEntry.SUCCESS, null
                ),
                new LogEntry(
                        Instant.parse("2026-12-05T10:02:00Z"),
                        "192.168.1.12", "user2",
                        LogEntry.FAILED, null
                )
        );

        AnalysisResult result = engine.analyze(entries);

        assertEquals(3, result.getTotalEntries());
    }

    @Test
    void shouldCountOnlyFailedLoginEvents() {
        DetectionEngine engine =
                new DetectionEngine(DetectionConfig.defaultConfig());

        List<LogEntry> entries = List.of(
                new LogEntry(
                        Instant.parse("2026-12-05T10:00:00Z"),
                        "192.168.1.10", "admin",
                        LogEntry.FAILED, null
                ),
                new LogEntry(
                        Instant.parse("2026-12-05T10:01:00Z"),
                        "192.168.1.11", "user1",
                        LogEntry.SUCCESS, null
                ),
                new LogEntry(
                        Instant.parse("2026-12-05T10:02:00Z"),
                        "192.168.1.12", "user2",
                        LogEntry.FAILED, null
                )
        );

        AnalysisResult result = engine.analyze(entries);

        assertEquals(2, result.getFailedLogins());
        assertEquals(1, result.getSuccessfulLogins());
    }

    private List<LogEntry> createFailedLoginEntries(
        int count, String username, String sourceIp) {

    List<LogEntry> entries = new ArrayList<>();

    Instant startTime = Instant.parse("2026-12-04T10:00:00Z");

    for (int i = 0; i < count; i++) {

        entries.add(new LogEntry(
                startTime.plusSeconds(i * 60),
                sourceIp,
                username,
                LogEntry.FAILED,
                "Failed login attempt"
        ));
    }

    return entries;
}
@Test
void shouldIncludeSuspiciousIpWhenAlertIsGenerated() {

    AnalysisResult result = engine.analyze(
            createFailedLoginEntries(5, "admin", "192.168.1.10")
    );

    assertTrue(result.getSuspiciousIps().contains("192.168.1.10"));
}

@Test
void shouldNotContainDuplicateSuspiciousIps() {

    AnalysisResult result = engine.analyze(
            createFailedLoginEntries(10, "admin", "192.168.1.10")
    );

    assertEquals(
            result.getSuspiciousIps().size(),
            new java.util.HashSet<>(result.getSuspiciousIps()).size()
    );
}

@Test
void shouldReturnEmptySuspiciousIpsWhenNoAlertIsGenerated() {

    AnalysisResult result = engine.analyze(
            createFailedLoginEntries(1, "admin", "192.168.1.10")
    );

    assertTrue(result.getSuspiciousIps().isEmpty());
}

@Test
void shouldIncludeDifferentSuspiciousIps() {

    List<LogEntry> entries = new ArrayList<>();

    entries.addAll(createFailedLoginEntries(
            5, "admin", "192.168.1.10"));

    entries.addAll(createFailedLoginEntries(
            5, "guest", "192.168.1.20"));

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.getSuspiciousIps().contains("192.168.1.10"));
    assertTrue(result.getSuspiciousIps().contains("192.168.1.20"));
}

@Test
void shouldReturnSuspiciousIpsAsUniqueValues() {

    AnalysisResult result = engine.analyze(
            createFailedLoginEntries(10, "admin", "192.168.1.10")
    );

    assertEquals(1, result.getSuspiciousIps().stream()
            .distinct()
            .count());
}
@Test
void shouldHandleMultipleSuccessfulLogins() {

    List<LogEntry> entries = new ArrayList<>();

    Instant time = Instant.parse("2026-12-04T10:00:00Z");

    for (int i = 0; i < 5; i++) {
        entries.add(new LogEntry(
                time.plusSeconds(i * 60),
                "192.168.1.10",
                "admin",
                LogEntry.SUCCESS,
                "Successful login"
        ));
    }

    AnalysisResult result = engine.analyze(entries);

    assertEquals(5, result.getSuccessfulLogins());
    assertEquals(0, result.getFailedLogins());
}

@Test
void shouldHandleMultipleFailedLogins() {

    AnalysisResult result = engine.analyze(
            createFailedLoginEntries(3, "admin", "192.168.1.10")
    );

    assertEquals(3, result.getFailedLogins());
    assertEquals(0, result.getSuccessfulLogins());
}

@Test
void shouldHandleMixedLoginEvents() {

    List<LogEntry> entries = new ArrayList<>();

    Instant time = Instant.parse("2026-12-04T10:00:00Z");

    entries.add(new LogEntry(time, "192.168.1.10",
            "admin", LogEntry.SUCCESS, "Success"));

    entries.add(new LogEntry(time.plusSeconds(60), "192.168.1.10",
            "admin", LogEntry.FAILED, "Failure"));

    entries.add(new LogEntry(time.plusSeconds(120), "192.168.1.10",
            "guest", LogEntry.SUCCESS, "Success"));

    AnalysisResult result = engine.analyze(entries);

    assertEquals(3, result.getTotalEntries());
    assertEquals(2, result.getSuccessfulLogins());
    assertEquals(1, result.getFailedLogins());
}

@Test
void shouldReturnZeroCountsForEmptyLogList() {

    AnalysisResult result = engine.analyze(new ArrayList<>());

    assertEquals(0, result.getTotalEntries());
    assertEquals(0, result.getFailedLogins());
    assertEquals(0, result.getSuccessfulLogins());
}

@Test
void shouldNotGenerateSuspiciousIpsForSuccessfulLoginsOnly() {

    List<LogEntry> entries = new ArrayList<>();

    Instant time = Instant.parse("2026-12-04T10:00:00Z");

    for (int i = 0; i < 3; i++) {
        entries.add(new LogEntry(
                time.plusSeconds(i * 60),
                "192.168.1.10",
                "admin",
                LogEntry.SUCCESS,
                "Successful login"
        ));
    }

    AnalysisResult result = engine.analyze(entries);

    assertTrue(result.getSuspiciousIps().isEmpty());
}

}