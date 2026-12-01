package com.cybersecurity.parallel;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;

public class CpuParallelAnalyzer {

    private ExecutorService executor;
    private Future<Integer> result;

    public CpuParallelAnalyzer()
    {
        executor =
                Executors.newFixedThreadPool(4);
    }

    public void startProcessing() throws Exception
    {
        Callable<Integer> task =
                () ->
                {
                    int count = 0;

                    for(int i=0;i<1000;i++)
                    {
                        count++;
                    }

                    return count;
                };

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

        result =
                executor.submit(task);

        System.out.println(
                result.get());

        executor.shutdown();

        System.out.println(
                "Parallel Processing Completed");
    }
}