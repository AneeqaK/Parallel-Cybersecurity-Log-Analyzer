package com.cybersecurity.parallel;
import java.util.concurrent.Future;
import com.cybersecurity.AnalysisResult;
import com.cybersecurity.detection.DetectionEngine;
import com.cybersecurity.loganalyzer.model.LogEntry;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class CpuParallelAnalyzer {

    private ExecutorService executor;

    private Future<Integer> result1;
    private Future<Integer> result2;
    private Future<Integer> result3;
    private Future<Integer> result4;

    private List<Future<Integer>> results;

    private int totalLogs = 10000;
    private int totalThreads = 4;
    private int chunkSize;

    private int totalSuspiciousLogs;

    public CpuParallelAnalyzer()
    {
        executor =
                Executors.newFixedThreadPool(4);

        chunkSize =
                totalLogs / totalThreads;

        results =
                new ArrayList<>();

        totalSuspiciousLogs = 0;

        System.out.println(
                "Chunk Size = "
                        + chunkSize);
    }

    public void startProcessing() throws Exception
    {
        int startIndex = 0;
        int endIndex = chunkSize;

        System.out.println(
                startIndex
                        + " -> "
                        + endIndex);

        startIndex = chunkSize;
        endIndex = chunkSize * 2;

        System.out.println(
                startIndex
                        + " -> "
                        + endIndex);

        startIndex = chunkSize * 2;
        endIndex = chunkSize * 3;

        System.out.println(
                startIndex
                        + " -> "
                        + endIndex);

        startIndex = chunkSize * 3;
        endIndex = totalLogs;

        System.out.println(
                startIndex
                        + " -> "
                        + endIndex);

        System.out.println(
                "=== Parallel Processing Started ===");

        System.out.println(
                "Thread Pool Size = 4");

        Callable<Integer> task1 =
                () ->
                {
                    return 100;
                };

        Callable<Integer> task2 =
                () ->
                {
                    return 120;
                };

        Callable<Integer> task3 =
                () ->
                {
                    return 110;
                };

        Callable<Integer> task4 =
                () ->
                {
                    return 90;
                };

        result1 = executor.submit(task1);
        result2 = executor.submit(task2);
        result3 = executor.submit(task3);
        result4 = executor.submit(task4);

        System.out.println(
                "Future 1 Result = "
                        + result1.get());

        System.out.println(
                "Future 2 Result = "
                        + result2.get());

        System.out.println(
                "Future 3 Result = "
                        + result3.get());

        System.out.println(
                "Future 4 Result = "
                        + result4.get());

        totalSuspiciousLogs =
                result1.get();

        totalSuspiciousLogs +=
                result2.get();

        totalSuspiciousLogs +=
                result3.get();

        totalSuspiciousLogs +=
                result4.get();

        System.out.println(
                "Total Suspicious Logs = "
                        + totalSuspiciousLogs);
        executor.shutdown();
        System.out.println(
                "=== Parallel Processing Completed ===");
    }
        public AnalysisResult analyze(
            List<LogEntry> records,
            int threadCount) throws Exception {
        long startTime = System.nanoTime();
        Map<String, List<LogEntry>> recordsByIp =
                new HashMap<>();
        // Group all records by IP address
        for (LogEntry entry : records) {
            recordsByIp
                    .computeIfAbsent(
                            entry.getSourceIp(),
                            ip -> new ArrayList<>()
                    )
                    .add(entry);
        }
        ExecutorService parallelExecutor =
                Executors.newFixedThreadPool(threadCount);
        List<Future<Set<LogEntry>>> futures =
                new ArrayList<>();
        try {
            List<List<LogEntry>> ipGroups =
                    new ArrayList<>();
            int groupCount = Math.min(
                    threadCount,
                    recordsByIp.size()
            );
            for (int i = 0; i < groupCount; i++) {
                ipGroups.add(new ArrayList<>());
            }
            int index = 0;
            for (List<LogEntry> ipRecords : recordsByIp.values()) {
                ipGroups.get(index % groupCount)
                        .addAll(ipRecords);
                index++;
            }
            // Submit detection tasks to CPU threads
            for (List<LogEntry> group : ipGroups) {
                Callable<Set<LogEntry>> task = () -> {
                    DetectionEngine engine =
                            new DetectionEngine();
                    return engine.detectSuspiciousAttempts(group);
                };
                futures.add(parallelExecutor.submit(task));
            }
            // Combine results from all threads
            Set<LogEntry> suspiciousRecords =
                    new HashSet<>();
            for (Future<Set<LogEntry>> future : futures) {
                suspiciousRecords.addAll(future.get());
            }
            long endTime = System.nanoTime();
            return new AnalysisResult(
                records.size(),
                suspiciousRecords.size(),
                endTime - startTime,
                suspiciousRecords
        );
        } finally {
            parallelExecutor.shutdown();
        }
    }
}