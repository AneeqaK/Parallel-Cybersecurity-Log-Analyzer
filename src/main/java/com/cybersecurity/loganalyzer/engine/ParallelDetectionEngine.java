package com.cybersecurity.loganalyzer.engine;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Multithreaded version of {@link DetectionEngine} that applies exactly the
 * same detection rules, so serial and parallel results are identical.
 *
 * Strategy (data partitioning):
 *  - IP-based rules (IP failures, multiple usernames, rapid attempts) only
 *    look at entries of one IP, so entries are grouped by IP and the groups
 *    are spread over the worker threads.
 *  - Account-based rules (account failures, success-after-failures,
 *    off-hours login) only look at entries of one username, so entries are
 *    grouped by username and spread over the worker threads.
 *  - Groups are assigned greedily (largest first, to the least loaded
 *    bucket) to balance the work. Each task owns its data and its own
 *    alert list, so no locks are needed; results are merged at the end.
 *
 * The grouping step and the final merge are sequential, which (Amdahl's
 * law) limits the achievable speedup.
 */
public class ParallelDetectionEngine {

    private final DetectionEngine rules;

    public ParallelDetectionEngine(DetectionConfig config) {
        this.rules = new DetectionEngine(config);
    }

    public AnalysisResult analyze(List<LogEntry> entries, int threads) {
        return analyze(entries, threads, threads);
    }

    /**
     * @param buckets number of data partitions
     * @param workers number of worker threads executing the partitions.
     *                workers = 1 gives the same partitioning without any
     *                concurrency, which the benchmark uses to separate the
     *                gain of threading from the gain of partitioning itself
     *                (better cache locality).
     */
    public AnalysisResult analyze(List<LogEntry> entries, int buckets, int workers) {
        int threads = buckets;

        if (entries == null) {
            throw new IllegalArgumentException("Log entries cannot be null.");
        }
        if (threads < 1 || workers < 1) {
            throw new IllegalArgumentException("Thread count must be at least 1.");
        }

        long start = System.nanoTime();

        int failed = 0;
        int success = 0;
        Map<String, List<LogEntry>> byIp = new HashMap<>();
        Map<String, List<LogEntry>> byUser = new HashMap<>();

        for (LogEntry e : entries) {
            if (e == null) {
                throw new IllegalArgumentException("Log entries cannot contain null values.");
            }
            if (e.isFailed()) failed++;
            if (e.isSuccessful()) success++;
            byIp.computeIfAbsent(e.getSourceIp(), k -> new ArrayList<>()).add(e);
            byUser.computeIfAbsent(e.getUsername(), k -> new ArrayList<>()).add(e);
        }

        List<List<LogEntry>> ipBuckets = balance(byIp, threads);
        List<List<LogEntry>> userBuckets = balance(byUser, threads);

        List<Callable<List<Alert>>> tasks = new ArrayList<>();
        for (List<LogEntry> bucket : ipBuckets) {
            if (bucket.isEmpty()) continue;
            tasks.add(() -> {
                List<Alert> out = new ArrayList<>();
                rules.detectRepeatedIpFailures(bucket, out);
                rules.detectMultipleUsernames(bucket, out);
                rules.detectRapidAttempts(bucket, out);
                return out;
            });
        }
        for (List<LogEntry> bucket : userBuckets) {
            if (bucket.isEmpty()) continue;
            tasks.add(() -> {
                List<Alert> out = new ArrayList<>();
                rules.detectRepeatedAccountFailures(bucket, out);
                rules.detectSuccessAfterFailures(bucket, out);
                rules.detectOffHoursLogins(bucket, out);
                return out;
            });
        }

        List<Alert> alerts = new ArrayList<>();
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        try {
            for (Future<List<Alert>> f : pool.invokeAll(tasks)) {
                alerts.addAll(f.get());
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Parallel analysis was interrupted.", ie);
        } catch (ExecutionException ee) {
            throw new IllegalStateException("Parallel analysis failed: " + ee.getCause(), ee.getCause());
        } finally {
            pool.shutdown();
        }

        alerts.sort(ALERT_ORDER);

        Set<String> suspiciousIps = new LinkedHashSet<>();
        for (Alert a : alerts) {
            suspiciousIps.add(a.getSourceIp());
        }

        return new AnalysisResult(
                "PARALLEL_DETECTION(" + threads + (workers == threads ? "" : "/" + workers) + ")",
                entries.size(), failed, success,
                alerts, new ArrayList<>(suspiciousIps),
                System.nanoTime() - start,
                "SUCCESS",
                "Parallel log analysis completed successfully.");
    }

    /** Stable ordering so results can be compared with the serial engine. */
    public static final Comparator<Alert> ALERT_ORDER =
            Comparator.comparing(Alert::getRuleId)
                    .thenComparing(Alert::getSourceIp)
                    .thenComparing(Alert::getUsername)
                    .thenComparingInt(Alert::getEventCount);

    /** Greedy load balancing: biggest groups first, into the lightest bucket. */
    private static List<List<LogEntry>> balance(Map<String, List<LogEntry>> groups, int buckets) {
        List<List<LogEntry>> result = new ArrayList<>();
        for (int i = 0; i < buckets; i++) result.add(new ArrayList<>());

        List<List<LogEntry>> sorted = new ArrayList<>(groups.values());
        sorted.sort((a, b) -> Integer.compare(b.size(), a.size()));

        for (List<LogEntry> group : sorted) {
            List<LogEntry> lightest = result.get(0);
            for (List<LogEntry> b : result) {
                if (b.size() < lightest.size()) lightest = b;
            }
            lightest.addAll(group);
        }
        return result;
    }
}
