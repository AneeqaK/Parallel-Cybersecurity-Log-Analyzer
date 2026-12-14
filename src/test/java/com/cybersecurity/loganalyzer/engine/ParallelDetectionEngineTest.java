package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.benchmark.BenchmarkRunner;
import com.cybersecurity.benchmark.SyntheticLogGenerator;
import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ParallelDetectionEngineTest {

    private final DetectionConfig config = DetectionConfig.defaultConfig();

    @Test
    void parallelMatchesSerialOnSyntheticData() {
        List<LogEntry> data = SyntheticLogGenerator.generate(30_000, 42L);
        AnalysisResult serial = new DetectionEngine(config).analyze(data);
        Set<String> expected = BenchmarkRunner.signature(serial);
        assertFalse(expected.isEmpty(), "synthetic data should trigger alerts");

        for (int threads : new int[]{1, 2, 3, 4, 8, 16}) {
            AnalysisResult parallel = new ParallelDetectionEngine(config).analyze(data, threads);
            assertEquals(expected, BenchmarkRunner.signature(parallel), threads + " threads");
            assertEquals(serial.getFailedLogins(), parallel.getFailedLogins());
            assertEquals(serial.getSuccessfulLogins(), parallel.getSuccessfulLogins());
            assertEquals(Set.copyOf(serial.getSuspiciousIps()), Set.copyOf(parallel.getSuspiciousIps()));
        }
    }

    @Test
    void parallelMatchesSerialWithOffHoursRuleEnabled() {
        DetectionConfig on = DetectionConfig.defaultConfig().setOffHours(true, 0, 5);
        List<LogEntry> data = SyntheticLogGenerator.generate(20_000, 3L);
        AnalysisResult serial = new DetectionEngine(on).analyze(data);
        assertTrue(serial.getAlerts().stream().anyMatch(a -> a.getRuleId().equals("OFF_HOURS_LOGIN")));
        assertEquals(BenchmarkRunner.signature(serial),
                BenchmarkRunner.signature(new ParallelDetectionEngine(on).analyze(data, 4)));
    }

    @Test
    void parallelMatchesSerialOnDemoFile() {
        List<LogEntry> data = new LogReader().readFile(Path.of("test-data/suspicious-demo.csv")).getValidRecords();
        assertEquals(
                BenchmarkRunner.signature(new DetectionEngine(config).analyze(data)),
                BenchmarkRunner.signature(new ParallelDetectionEngine(config).analyze(data, 4)));
    }

    @Test
    void samePartitionsOnOneWorkerGiveIdenticalResults() {
        List<LogEntry> data = SyntheticLogGenerator.generate(20_000, 5L);
        Set<String> expected = BenchmarkRunner.signature(new DetectionEngine(config).analyze(data));
        ParallelDetectionEngine engine = new ParallelDetectionEngine(config);
        assertEquals(expected, BenchmarkRunner.signature(engine.analyze(data, 8, 1)));
        assertEquals(expected, BenchmarkRunner.signature(engine.analyze(data, 4, 2)));
        assertThrows(IllegalArgumentException.class, () -> engine.analyze(data, 4, 0));
    }

    @Test
    void duplicateAlertsAreNotRaisedTwice() {
        List<LogEntry> data = SyntheticLogGenerator.generate(20_000, 9L);
        AnalysisResult r = new DetectionEngine(config).analyze(data);
        Set<String> keys = new java.util.HashSet<>();
        r.getAlerts().forEach(a -> assertTrue(keys.add(a.getRuleId() + "|" + a.getSourceIp() + "|" + a.getUsername())));
        assertEquals(r.getSuspiciousIps().size(), Set.copyOf(r.getSuspiciousIps()).size());
    }

    @Test
    void rejectsBadArguments() {
        ParallelDetectionEngine e = new ParallelDetectionEngine(config);
        assertThrows(IllegalArgumentException.class, () -> e.analyze(null, 2));
        assertThrows(IllegalArgumentException.class, () -> e.analyze(List.of(), 0));
    }

    @Test
    void emptyInputGivesNoAlerts() {
        assertFalse(new ParallelDetectionEngine(config).analyze(List.of(), 4).hasAlerts());
    }

    @Test
    void offHoursLoginIsFlaggedAndCanBeDisabled() {
        List<LogEntry> data = List.of(new LogEntry(
                LocalDateTime.parse("2026-12-01T03:15:00"), "10.1.1.1", "bob", "SUCCESS", null));
        // disabled by default
        assertFalse(new DetectionEngine(DetectionConfig.defaultConfig()).analyze(data).hasAlerts());

        DetectionConfig on = DetectionConfig.defaultConfig().setOffHours(true, 0, 5);
        AnalysisResult r = new DetectionEngine(on).analyze(data);
        assertTrue(r.getAlerts().stream().anyMatch(a -> a.getRuleId().equals("OFF_HOURS_LOGIN")));
        assertThrows(IllegalArgumentException.class, () -> DetectionConfig.defaultConfig().setOffHours(true, 5, 5));
    }

    @Test
    void riskScoreRanksSuccessAfterFailuresHighest() {
        List<LogEntry> data = new LogReader().readFile(Path.of("test-data/suspicious-demo.csv")).getValidRecords();
        List<IpRisk> risks = RiskScorer.score(new DetectionEngine(config).analyze(data));
        assertFalse(risks.isEmpty());
        assertEquals("203.0.113.50", risks.get(0).getIp());
        assertTrue(risks.get(0).getScore() <= 100);
        assertEquals("CRITICAL", RiskScorer.levelFor(75));
        assertEquals("LOW", RiskScorer.levelFor(5));
    }
}
