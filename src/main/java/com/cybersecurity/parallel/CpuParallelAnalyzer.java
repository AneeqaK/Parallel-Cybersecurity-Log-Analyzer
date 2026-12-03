package com.cybersecurity.parallel;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class CpuParallelAnalyzer {

    private ExecutorService executor;
    private List<Future<Integer>> results;

    private int totalLogs = 10000;
    private int totalThreads = 4;
    private int chunkSize;

    public CpuParallelAnalyzer()
    {
        executor =
                Executors.newFixedThreadPool(4);

        chunkSize =
                totalLogs / totalThreads;

        results =
                new ArrayList<>();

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
                () -> 100;

        Callable<Integer> task2 =
                () -> 120;

        Callable<Integer> task3 =
                () -> 110;

        Callable<Integer> task4 =
                () -> 90;

        results.add(
                executor.submit(task1));

        results.add(
                executor.submit(task2));

        results.add(
                executor.submit(task3));

        results.add(
                executor.submit(task4));

        int totalSuspiciousLogs = 0;

        for(Future<Integer> future : results)
        {
            int count =
                    future.get();

            System.out.println(
                    count);

            totalSuspiciousLogs +=
                    count;
        }

        System.out.println(
                "Total Suspicious Logs = "
                        + totalSuspiciousLogs);

        executor.shutdown();

        System.out.println(
                "=== Parallel Processing Completed ===");
    }
}