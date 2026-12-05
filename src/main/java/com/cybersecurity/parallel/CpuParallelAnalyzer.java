package com.cybersecurity.parallel;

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
}