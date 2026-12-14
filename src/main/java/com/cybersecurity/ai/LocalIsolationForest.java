package com.cybersecurity.ai;

import com.cybersecurity.loganalyzer.model.LogEntry;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;

/**
 * Small, dependency-free Isolation Forest for unsupervised local anomaly detection.
 * It learns a baseline from the IP activity in the current scan; it does not send data anywhere.
 */
public final class LocalIsolationForest {
    private static final int TREE_COUNT = 100;
    private static final int MAX_SAMPLE = 256;
    private static final double ALERT_THRESHOLD = 0.62;
    private static final int MIN_IPS = 8;

    public record Anomaly(String ip, double score, int events, int failed, int uniqueUsers) { }
    public record Report(List<Anomaly> anomalies, int ipsEvaluated, String note) {
        public Report { anomalies = List.copyOf(anomalies); }
        public boolean hasAnomalies() { return !anomalies.isEmpty(); }
    }

    public Report analyze(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty())
            return new Report(List.of(), 0, "No log events were available for local model analysis.");

        Map<String, List<LogEntry>> byIp = new TreeMap<>();
        for (LogEntry e : entries) byIp.computeIfAbsent(e.getSourceIp(), k -> new ArrayList<>()).add(e);
        if (byIp.size() < MIN_IPS)
            return new Report(List.of(), byIp.size(), "Local ML needs at least " + MIN_IPS
                    + " distinct source IPs in this scan; current scan has " + byIp.size()
                    + ". Rule-based detection remains active.");

        List<String> ips = new ArrayList<>(byIp.keySet());
        double[][] data = new double[ips.size()][6];
        for (int i = 0; i < ips.size(); i++) data[i] = features(byIp.get(ips.get(i)));

        int sampleSize = Math.min(MAX_SAMPLE, data.length);
        Random random = new Random(20261212L); // deterministic results for repeatable scans
        List<Node> forest = new ArrayList<>(TREE_COUNT);
        for (int t = 0; t < TREE_COUNT; t++) {
            int[] sample = sampleIndices(data.length, sampleSize, random);
            forest.add(build(data, sample, 0, (int) Math.ceil(Math.log(sampleSize) / Math.log(2)), random));
        }

        List<Anomaly> anomalies = new ArrayList<>();
        for (int i = 0; i < ips.size(); i++) {
            double path = 0;
            for (Node tree : forest) path += pathLength(data[i], tree, 0);
            double averagePath = path / TREE_COUNT;
            double score = Math.pow(2.0, -averagePath / averagePathLength(sampleSize));
            if (score >= ALERT_THRESHOLD) {
                List<LogEntry> group = byIp.get(ips.get(i));
                int failed = (int) group.stream().filter(LogEntry::isFailed).count();
                int users = (int) group.stream().map(LogEntry::getUsername).distinct().count();
                anomalies.add(new Anomaly(ips.get(i), score, group.size(), failed, users));
            }
        }
        anomalies.sort(Comparator.comparingDouble(Anomaly::score).reversed());
        return new Report(anomalies, ips.size(), anomalies.isEmpty()
                ? "Local Isolation Forest found no strong statistical outliers in this scan."
                : "Local Isolation Forest identified unusual IP activity. Review it; an anomaly is not proof of an attack.");
    }

    private static double[] features(List<LogEntry> events) {
        int failed = 0, success = 0;
        Set<String> users = new HashSet<>();
        LocalDateTime min = events.get(0).getTimestamp(), max = min;
        for (LogEntry e : events) {
            if (e.isFailed()) failed++; else success++;
            users.add(e.getUsername());
            if (e.getTimestamp().isBefore(min)) min = e.getTimestamp();
            if (e.getTimestamp().isAfter(max)) max = e.getTimestamp();
        }
        double minutes = Math.max(1.0, Duration.between(min, max).toSeconds() / 60.0);
        return new double[]{events.size(), failed, success, users.size(),
                failed / (double) events.size(), events.size() / minutes};
    }

    private static int[] sampleIndices(int count, int size, Random r) {
        int[] all = new int[count];
        for (int i = 0; i < count; i++) all[i] = i;
        for (int i = 0; i < size; i++) {
            int j = i + r.nextInt(count - i);
            int x = all[i]; all[i] = all[j]; all[j] = x;
        }
        return Arrays.copyOf(all, size);
    }

    private static Node build(double[][] data, int[] indices, int depth, int limit, Random r) {
        if (indices.length <= 1 || depth >= limit) return new Node(-1, 0, null, null, indices.length);
        int dimensions = data[0].length;
        int feature = r.nextInt(dimensions);
        double min = Double.POSITIVE_INFINITY, max = Double.NEGATIVE_INFINITY;
        for (int idx : indices) { min = Math.min(min, data[idx][feature]); max = Math.max(max, data[idx][feature]); }
        if (min == max) {
            for (int tries = 0; tries < dimensions && min == max; tries++) {
                feature = (feature + 1) % dimensions;
                min = Double.POSITIVE_INFINITY; max = Double.NEGATIVE_INFINITY;
                for (int idx : indices) { min = Math.min(min, data[idx][feature]); max = Math.max(max, data[idx][feature]); }
            }
        }
        if (min == max) return new Node(-1, 0, null, null, indices.length);
        double split = min + r.nextDouble() * (max - min);
        int leftCount = 0;
        for (int idx : indices) if (data[idx][feature] < split) leftCount++;
        if (leftCount == 0 || leftCount == indices.length) return new Node(-1, 0, null, null, indices.length);
        int[] left = new int[leftCount], right = new int[indices.length - leftCount];
        int li = 0, ri = 0;
        for (int idx : indices) { if (data[idx][feature] < split) left[li++] = idx; else right[ri++] = idx; }
        return new Node(feature, split, build(data, left, depth + 1, limit, r),
                build(data, right, depth + 1, limit, r), indices.length);
    }

    private static double pathLength(double[] row, Node n, int depth) {
        if (n.feature < 0) return depth + averagePathLength(n.size);
        return row[n.feature] < n.split ? pathLength(row, n.left, depth + 1)
                : pathLength(row, n.right, depth + 1);
    }

    private static double averagePathLength(int n) {
        if (n <= 1) return 0;
        if (n == 2) return 1;
        double harmonic = Math.log(n - 1) + 0.5772156649;
        return 2 * harmonic - 2.0 * (n - 1) / n;
    }

    private record Node(int feature, double split, Node left, Node right, int size) { }
}
