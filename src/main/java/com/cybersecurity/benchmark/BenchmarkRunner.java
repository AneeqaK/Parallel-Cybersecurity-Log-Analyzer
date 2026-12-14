package com.cybersecurity.benchmark;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.engine.DetectionEngine;
import com.cybersecurity.loganalyzer.engine.ParallelDetectionEngine;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;

/**
 * Measures the serial engine and the parallel engine with several thread
 * counts on the same data. Each configuration gets warm-up runs (JIT
 * warm-up) and several timed runs; the median is reported. The alert sets
 * are compared to prove that serial and parallel give identical results.
 */
public final class BenchmarkRunner {

    private BenchmarkRunner() { }

    public static List<BenchmarkPoint> run(List<LogEntry> entries, int[] threadCounts,
                                           int warmups, int repeats,
                                           DetectionConfig config,
                                           Consumer<String> progress) {
        if (entries == null || entries.isEmpty()) {
            throw new IllegalArgumentException("No log entries to benchmark.");
        }
        if (repeats < 1) {
            throw new IllegalArgumentException("Repeats must be at least 1.");
        }
        Consumer<String> say = progress == null ? s -> { } : progress;

        DetectionEngine serial = new DetectionEngine(config);
        ParallelDetectionEngine parallel = new ParallelDetectionEngine(config);

        say.accept("Serial baseline...");
        for (int i = 0; i < warmups; i++) serial.analyze(entries);
        double[] times = new double[repeats];
        AnalysisResult serialResult = null;
        for (int i = 0; i < repeats; i++) {
            long t = System.nanoTime();
            serialResult = serial.analyze(entries);
            times[i] = (System.nanoTime() - t) / 1_000_000.0;
        }
        double serialMs = median(times);
        Set<String> reference = signature(serialResult);

        List<BenchmarkPoint> points = new ArrayList<>();
        points.add(new BenchmarkPoint(0, serialMs, 1.0, 1.0, serialResult.getAlerts().size(), true, 1.0));

        for (int threads : threadCounts) {
            say.accept("Parallel with " + threads + " thread(s)...");
            for (int i = 0; i < warmups; i++) parallel.analyze(entries, threads);
            AnalysisResult last = null;
            for (int i = 0; i < repeats; i++) {
                long t = System.nanoTime();
                last = parallel.analyze(entries, threads);
                times[i] = (System.nanoTime() - t) / 1_000_000.0;
            }
            double ms = median(times);
            double speedup = serialMs / ms;

            // Same partitioning executed by ONE worker: isolates the gain that
            // comes from threading from the gain of partitioning itself.
            double gain = 1.0;
            if (threads > 1) {
                say.accept("Partitioned baseline with " + threads + " buckets, 1 worker...");
                for (int i = 0; i < warmups; i++) parallel.analyze(entries, threads, 1);
                for (int i = 0; i < repeats; i++) {
                    long t = System.nanoTime();
                    parallel.analyze(entries, threads, 1);
                    times[i] = (System.nanoTime() - t) / 1_000_000.0;
                }
                gain = median(times) / ms;
            }
            points.add(new BenchmarkPoint(threads, ms, speedup, speedup / threads,
                    last.getAlerts().size(), reference.equals(signature(last)), gain));
        }
        return points;
    }

    /** Order-independent fingerprint of the alerts of a result. */
    public static Set<String> signature(AnalysisResult r) {
        Set<String> s = new TreeSet<>();
        for (Alert a : r.getAlerts()) {
            s.add(a.getRuleId() + "|" + a.getSourceIp() + "|" + a.getUsername() + "|" + a.getEventCount());
        }
        return s;
    }

    private static double median(double[] values) {
        double[] copy = Arrays.copyOf(values, values.length);
        Arrays.sort(copy);
        int n = copy.length;
        return n % 2 == 1 ? copy[n / 2] : (copy[n / 2 - 1] + copy[n / 2]) / 2.0;
    }
}
