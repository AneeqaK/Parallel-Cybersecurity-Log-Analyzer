package com.cybersecurity.report;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.engine.DetectionEngine;
import com.cybersecurity.loganalyzer.engine.RiskScorer;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class HtmlReportWriterTest {

    @Test
    void escapesAttackerControlledFields() {
        String evil = "<script>alert(1)</script>";
        List<LogEntry> list = new ArrayList<>();
        LocalDateTime t = LocalDateTime.parse("2026-12-01T10:00:00");
        for (int i = 0; i < 5; i++) list.add(new LogEntry(t.plusSeconds(i), "10.0.0.1", evil, "FAILED", null));
        AnalysisResult r = new DetectionEngine(DetectionConfig.defaultConfig()).analyze(list);
        assertTrue(r.hasAlerts());
        String html = HtmlReportWriter.build("x<b>.csv", r, RiskScorer.score(r), null, null);
        assertFalse(html.contains("<script>alert(1)"));
        assertTrue(html.contains("&lt;script&gt;"));
        assertFalse(html.contains("x<b>.csv"));
    }

    @Test
    void escapeHandlesNullAndQuotes() {
        assertEquals("", HtmlReportWriter.escape(null));
        assertEquals("&quot;&amp;&#39;", HtmlReportWriter.escape("\"&'"));
    }
}
