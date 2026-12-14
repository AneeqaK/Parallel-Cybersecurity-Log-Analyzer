package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.loganalyzer.logprocessing.AuthLogReader;
import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.model.LogReadResult;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class AuthLogReaderTest {

    @Test
    void parsesFailedAndAcceptedLinesAndSkipsOthers() {
        LogReadResult r = new LogReader().readFile(Path.of("test-data/auth-sample.log"));
        assertEquals(10, r.getTotalValidRecords());
        assertFalse(r.hasErrors());
    }

    @Test
    void handlesInvalidUserAndExtractsFields() {
        LogEntry e = new AuthLogReader(2026).parseLine(
                "Dec 11 03:12:10 web01 sshd[2201]: Failed password for invalid user admin from 203.0.113.50 port 51122 ssh2");
        assertNotNull(e);
        assertEquals("admin", e.getUsername());
        assertEquals("203.0.113.50", e.getSourceIp());
        assertTrue(e.isFailed());
        assertEquals(12, e.getTimestamp().getMonthValue());
    }

    @Test
    void ignoresUnrelatedAndMalformedLines() {
        AuthLogReader reader = new AuthLogReader(2026);
        assertNull(reader.parseLine("Dec 11 03:10:01 web01 CRON[1201]: session opened"));
        assertNull(reader.parseLine("garbage"));
        assertNull(reader.parseLine("Dec 11 03:12:10 h sshd[1]: Failed password for x from 999.1.1.1 port 1"));
    }

    @Test
    void authLogProducesAlerts() {
        var records = new LogReader().readFile(Path.of("test-data/auth-sample.log")).getValidRecords();
        var result = new DetectionEngine(com.cybersecurity.loganalyzer.config.DetectionConfig.defaultConfig()).analyze(records);
        assertTrue(result.getAlerts().stream().anyMatch(a -> a.getRuleId().equals("SUCCESS_AFTER_FAILURES")));
    }
}
