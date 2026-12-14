package com.cybersecurity.benchmark;

import com.cybersecurity.loganalyzer.model.LogEntry;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Generates reproducible synthetic login logs for benchmarking: mostly
 * normal traffic plus a few attacker IPs (brute force, password spraying)
 * so the detection rules have something to find.
 */
public final class SyntheticLogGenerator {

    private SyntheticLogGenerator() { }

    public static List<LogEntry> generate(int count, long seed) {
        if (count < 1) {
            throw new IllegalArgumentException("Count must be positive.");
        }
        Random rnd = new Random(seed);
        LocalDateTime base = LocalDateTime.of(2026, 12, 1, 0, 0, 0);
        int ipPool = Math.max(50, Math.min(5000, count / 100));
        int userPool = Math.max(20, Math.min(2000, count / 200));
        int attackers = Math.max(3, ipPool / 100);

        List<LogEntry> list = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            boolean attack = rnd.nextInt(100) < 8;            // 8% attacker traffic
            int ipIdx = attack ? rnd.nextInt(attackers) : attackers + rnd.nextInt(ipPool);
            String ip = "10." + (ipIdx / 250 % 250) + "." + (ipIdx % 250) + "." + (1 + (ipIdx % 200));
            String user = attack && rnd.nextBoolean()
                    ? "user" + rnd.nextInt(userPool)
                    : "user" + (ipIdx % userPool);
            String status = attack
                    ? (rnd.nextInt(100) < 92 ? LogEntry.FAILED : LogEntry.SUCCESS)
                    : (rnd.nextInt(100) < 6 ? LogEntry.FAILED : LogEntry.SUCCESS);
            // spread over 24 hours; attackers cluster in bursts
            long seconds = attack
                    ? (rnd.nextInt(24) * 3600L + rnd.nextInt(300))
                    : rnd.nextInt(24 * 3600);
            list.add(new LogEntry(base.plusSeconds(seconds), ip, user, status, null));
        }
        return list;
    }
}
