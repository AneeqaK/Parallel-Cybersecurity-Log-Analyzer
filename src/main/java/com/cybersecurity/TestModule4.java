package com.cybersecurity;

import com.cybersecurity.performance.PerformanceMonitor;

public class TestModule4 {

    public static void main(String[] args) {

        PerformanceMonitor pm =
                new PerformanceMonitor();

        System.out.println(
                "Speedup = " +
                pm.calculateSpeedup(1000, 500));
    }
}