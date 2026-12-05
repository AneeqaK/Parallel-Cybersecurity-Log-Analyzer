package com.cybersecurity;

import com.cybersecurity.performance.PerformanceMonitor;

public class TestModule4 {

    public static void main(String[] args) {

        PerformanceMonitor pm =
                new PerformanceMonitor();

        System.out.println(
                "Speedup = " +
                pm.calculateSpeedup(1000, 500));
                    System.out.println(
                      "Throughput = " +
                       pm.calculateThroughput(
                        10000,
                          2000));
                          System.out.println(
        "Efficiency = " +
        pm.calculateEfficiency(
                2.0,
                4));
                System.out.println(
        
                System.out.println(
        "Average Time = " +
        pm.calculateAverageTime(
                100,
                200,
                300));
                pm.startBenchmark();
                System.out.println(
        "Average Time = " +
        pm.calculateAverageTime(
                100,
                200,
                300));
pm.startBenchmark();
                pm.stopBenchmark();
    }
}