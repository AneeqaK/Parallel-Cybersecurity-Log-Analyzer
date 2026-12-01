package com.cybersecurity.loganalyzer.performance;

public class PerformanceMonitor {

    public PerformanceMonitor() {

    }

    public double calculateSpeedup(
            double serialTime,
            double parallelTime) {

        if (parallelTime <= 0) {
            return 0;
        }

        return serialTime / parallelTime;
    }

    public double calculateThroughput(
            int records,
            double timeMs) {

        return records / (timeMs / 1000.0);
    }
}