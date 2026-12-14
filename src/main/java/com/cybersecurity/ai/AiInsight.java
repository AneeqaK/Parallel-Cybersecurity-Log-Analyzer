package com.cybersecurity.ai;

import java.util.List;

/**
 * Result of the AI analysis step: an overall risk level, a short
 * summary, key findings and recommended actions.
 */
public final class AiInsight {

    public static final String SOURCE_AI = "LOCAL_OLLAMA";
    public static final String SOURCE_OFFLINE = "LOCAL_ML_AND_RULES";

    private final String riskLevel;     // LOW | MEDIUM | HIGH | CRITICAL
    private final String summary;
    private final List<String> findings;
    private final List<String> recommendations;
    private final String source;        // SOURCE_AI or SOURCE_OFFLINE
    private final String note;          // e.g. why the offline fallback was used

    public AiInsight(String riskLevel, String summary, List<String> findings,
                     List<String> recommendations, String source, String note) {
        this.riskLevel = normalizeRisk(riskLevel);
        this.summary = summary == null ? "" : summary.trim();
        this.findings = findings == null ? List.of() : List.copyOf(findings);
        this.recommendations = recommendations == null ? List.of() : List.copyOf(recommendations);
        this.source = source == null ? SOURCE_OFFLINE : source;
        this.note = note == null ? "" : note;
    }

    public static String normalizeRisk(String risk) {
        if (risk == null) return "LOW";
        String r = risk.trim().toUpperCase();
        return switch (r) {
            case "LOW", "MEDIUM", "HIGH", "CRITICAL" -> r;
            default -> "MEDIUM"; // unknown value from the model: be cautious, not silent
        };
    }

    public String getRiskLevel() { return riskLevel; }
    public String getSummary() { return summary; }
    public List<String> getFindings() { return findings; }
    public List<String> getRecommendations() { return recommendations; }
    public String getSource() { return source; }
    public String getNote() { return note; }
    public boolean isFromAi() { return SOURCE_AI.equals(source); }

    /** Plain-text rendering for the GUI and the alert log. */
    public String toDisplayText() {
        StringBuilder sb = new StringBuilder();
        sb.append("Risk level: ").append(riskLevel)
          .append("   (source: ").append(isFromAi() ? "local Ollama model" : "local rules + Isolation Forest").append(")\n\n");
        sb.append(summary).append("\n");
        if (!findings.isEmpty()) {
            sb.append("\nKey findings:\n");
            for (String f : findings) sb.append("  - ").append(f).append("\n");
        }
        if (!recommendations.isEmpty()) {
            sb.append("\nRecommended actions:\n");
            for (String r : recommendations) sb.append("  - ").append(r).append("\n");
        }
        if (!note.isEmpty()) {
            sb.append("\nNote: ").append(note).append("\n");
        }
        return sb.toString();
    }
}
