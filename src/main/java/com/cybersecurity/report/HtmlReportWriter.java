package com.cybersecurity.report;

import com.cybersecurity.ai.AiInsight;
import com.cybersecurity.benchmark.BenchmarkPoint;
import com.cybersecurity.loganalyzer.engine.IpRisk;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Builds a self-contained HTML incident report (open it in a browser and
 * use Print > Save as PDF for a PDF). Every value that comes from the log
 * file is HTML-escaped, so a malicious username cannot inject markup.
 */
public final class HtmlReportWriter {

    private HtmlReportWriter() { }

    public static String escape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    public static String build(String fileName, AnalysisResult result, List<IpRisk> risks,
                               AiInsight insight, List<BenchmarkPoint> benchmark) {
        StringBuilder h = new StringBuilder();
        h.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
         .append("<title>Security Incident Report</title><style>")
         .append("body{background:#0b0b0b;color:#eee;font-family:Segoe UI,Arial,sans-serif;margin:0;padding:32px}")
         .append("h1{color:#ff8c00;margin:0 0 4px}h2{color:#ff8c00;border-bottom:2px solid #800000;padding-bottom:4px;margin-top:32px}")
         .append(".sub{color:#999;margin-bottom:24px}.cards{display:flex;gap:12px;flex-wrap:wrap}")
         .append(".card{background:#1a1a1a;border-left:5px solid #800000;padding:12px 18px;min-width:150px}")
         .append(".card b{display:block;font-size:26px;color:#ff8c00}")
         .append("table{border-collapse:collapse;width:100%;margin-top:8px}")
         .append("th{background:#800000;color:#fff;text-align:left;padding:8px}")
         .append("td{padding:7px 8px;border-bottom:1px solid #2a2a2a}tr:nth-child(even) td{background:#141414}")
         .append(".CRITICAL,.HIGH{color:#ff5a36;font-weight:bold}.MEDIUM{color:#ff8c00}.LOW{color:#8bc34a}")
         .append("pre{background:#1a1a1a;padding:14px;white-space:pre-wrap;border-left:5px solid #ff8c00}")
         .append("</style></head><body>");

        h.append("<h1>Security Incident Report</h1><div class=\"sub\">File: ")
         .append(escape(fileName)).append(" &middot; Generated ")
         .append(LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")))
         .append("</div>");

        h.append("<div class=\"cards\">")
         .append(card("Log entries", String.valueOf(result.getTotalEntries())))
         .append(card("Failed logins", String.valueOf(result.getFailedLogins())))
         .append(card("Alerts", String.valueOf(result.getAlerts().size())))
         .append(card("Suspicious IPs", String.valueOf(result.getSuspiciousIps().size())));
        if (insight != null) {
            h.append(card("Overall risk", escape(insight.getRiskLevel())));
        }
        h.append("</div>");

        if (insight != null) {
            h.append("<h2>AI / Risk Assessment</h2><pre>")
             .append(escape(insight.toDisplayText())).append("</pre>");
        }

        h.append("<h2>Alerts</h2>");
        if (result.getAlerts().isEmpty()) {
            h.append("<p>No alerts were generated.</p>");
        } else {
            h.append("<table><tr><th>Severity</th><th>Rule</th><th>IP address</th><th>Username</th><th>Events</th><th>Description</th></tr>");
            for (Alert a : result.getAlerts()) {
                h.append("<tr><td class=\"").append(escape(a.getSeverity())).append("\">")
                 .append(escape(a.getSeverity())).append("</td><td>").append(escape(a.getRuleId()))
                 .append("</td><td>").append(escape(a.getSourceIp()))
                 .append("</td><td>").append(escape(a.getUsername()))
                 .append("</td><td>").append(a.getEventCount())
                 .append("</td><td>").append(escape(a.getDescription())).append("</td></tr>");
            }
            h.append("</table>");
        }

        if (risks != null && !risks.isEmpty()) {
            h.append("<h2>IP Risk Ranking</h2><table><tr><th>IP address</th><th>Score</th><th>Level</th><th>Rules triggered</th></tr>");
            for (IpRisk r : risks) {
                h.append("<tr><td>").append(escape(r.getIp())).append("</td><td>").append(r.getScore())
                 .append("</td><td class=\"").append(r.getLevel()).append("\">").append(r.getLevel())
                 .append("</td><td>").append(escape(String.join(", ", r.getRules()))).append("</td></tr>");
            }
            h.append("</table>");
        }

        if (benchmark != null && !benchmark.isEmpty()) {
            h.append("<h2>Performance Benchmark</h2><table><tr><th>Mode</th><th>Time (ms)</th><th>Speedup</th><th>Efficiency</th><th>Threading gain</th><th>Same result as serial</th></tr>");
            for (BenchmarkPoint p : benchmark) {
                h.append("<tr><td>").append(escape(p.getLabel())).append("</td><td>")
                 .append(String.format("%.2f", p.getMillis())).append("</td><td>")
                 .append(String.format("%.2fx", p.getSpeedup())).append("</td><td>")
                 .append(String.format("%.0f%%", p.getEfficiency() * 100)).append("</td><td>")
                 .append(p.getThreads() > 1 ? String.format("%.2fx", p.getThreadingGain()) : "-").append("</td><td>")
                 .append(p.isSameAsSerial() ? "yes" : "NO").append("</td></tr>");
            }
            h.append("</table>");
        }
        h.append("</body></html>");
        return h.toString();
    }

    public static void write(Path target, String html) throws IOException {
        Files.writeString(target, html, StandardCharsets.UTF_8);
    }

    private static String card(String title, String value) {
        return "<div class=\"card\">" + title + "<b>" + value + "</b></div>";
    }
}
