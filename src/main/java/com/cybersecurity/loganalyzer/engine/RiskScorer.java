package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Turns alerts into a per-IP risk score. Each distinct rule that fired for
 * an IP adds its weight once (repeats of the same rule do not stack), and
 * the total is capped at 100.
 */
public final class RiskScorer {

    private RiskScorer() { }

    static int weight(String ruleId) {
        return switch (ruleId) {
            case "SUCCESS_AFTER_FAILURES" -> 40;
            case "MULTIPLE_USERNAMES" -> 25;
            case "ACCOUNT_FAILURES", "IP_FAILURES" -> 20;
            case "RAPID_ATTEMPTS" -> 15;
            case "OFF_HOURS_LOGIN" -> 10;
            default -> 10;
        };
    }

    public static String levelFor(int score) {
        if (score >= 70) return "CRITICAL";
        if (score >= 40) return "HIGH";
        if (score >= 20) return "MEDIUM";
        return "LOW";
    }

    /** Returns IPs ordered from most to least risky. */
    public static List<IpRisk> score(AnalysisResult result) {
        Map<String, Set<String>> rulesByIp = new HashMap<>();
        Map<String, Integer> countByIp = new HashMap<>();

        for (Alert a : result.getAlerts()) {
            rulesByIp.computeIfAbsent(a.getSourceIp(), k -> new LinkedHashSet<>()).add(a.getRuleId());
            countByIp.merge(a.getSourceIp(), 1, Integer::sum);
        }

        List<IpRisk> list = new ArrayList<>();
        for (Map.Entry<String, Set<String>> e : rulesByIp.entrySet()) {
            int total = 0;
            for (String rule : e.getValue()) total += weight(rule);
            int score = Math.min(100, total);
            list.add(new IpRisk(e.getKey(), score, levelFor(score),
                    countByIp.get(e.getKey()), e.getValue()));
        }
        list.sort(Comparator.comparingInt(IpRisk::getScore).reversed()
                .thenComparing(IpRisk::getIp));
        return list;
    }
}
