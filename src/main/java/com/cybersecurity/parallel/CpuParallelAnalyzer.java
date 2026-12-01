package com.cybersecurity.parallel;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class CpuParallelAnalyzer {

    private ExecutorService executor;

    public CpuParallelAnalyzer()
    {
        executor =
                Executors.newFixedThreadPool(4);
    }

    public void startProcessing()
    {
        System.out.println(
                "Parallel Processing Started");

        executor.execute(() ->
        {
            System.out.println(
                    Thread.currentThread().getName());
        });

        executor.execute(() ->
        {
            System.out.println(
                    Thread.currentThread().getName());
        });

        executor.execute(() ->
        {
            System.out.println(
                    Thread.currentThread().getName());
        });

        executor.execute(() ->
        {
            System.out.println(
                    Thread.currentThread().getName());
        });

        executor.shutdown();

        System.out.println(
                "Parallel Processing Completed");
    }
}