package com.cybersecurity.loganalyzer.engine;

import java.util.Set;

/** Risk score (0-100) of one IP address, derived from its alerts. */
public final class IpRisk {
    private final String ip;
    private final int score;
    private final String level;
    private final int alertCount;
    private final Set<String> rules;

    public IpRisk(String ip, int score, String level, int alertCount, Set<String> rules) {
        this.ip = ip;
        this.score = score;
        this.level = level;
        this.alertCount = alertCount;
        this.rules = Set.copyOf(rules);
    }

    public String getIp() { return ip; }
    public int getScore() { return score; }
    public String getLevel() { return level; }
    public int getAlertCount() { return alertCount; }
    public Set<String> getRules() { return rules; }
}
