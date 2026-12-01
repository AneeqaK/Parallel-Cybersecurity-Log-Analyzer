package com.cybersecurity.parallel;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
/**
 * CPU Parallel Analyzer
 */
public class CpuParallelAnalyzer {

    private ExecutorService executor;

    public CpuParallelAnalyzer()
    {
        executor =
                Executors.newFixedThreadPool(4);
    }
// Starts parallel log processing
    public void startProcessing()
    {
        System.out.println(
                "Parallel Processing Started");

        System.out.println(
                "Thread Pool Size = 4");

        executor.execute(() ->
        {
            System.out.println(
                    "Task 1 : "
                    + Thread.currentThread().getName());
        });

        executor.execute(() ->
        {
            System.out.println(
                    "Task 2 : "
                    + Thread.currentThread().getName());
        });

        executor.execute(() ->
        {
            System.out.println(
                    "Task 3 : "
                    + Thread.currentThread().getName());
        });

        executor.execute(() ->
        {
            System.out.println(
                    "Task 4 : "
                    + Thread.currentThread().getName());
        });

        executor.shutdown();

        System.out.println(
                "Parallel Processing Completed");
    }
}