package com.cybersecurity.loganalyzer.performance;

public class PerformanceMonitor {

    public PerformanceMonitor() {

    }

    public double calculateSpeedup(
            double serialTime,
            double parallelTime) {

        return serialTime / parallelTime;
    }
}