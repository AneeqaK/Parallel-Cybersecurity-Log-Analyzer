package com.cybersecurity.loganalyzer.performance;

import com.cybersecurity.loganalyzer.model.BenchmarkResult;

public class PerformanceMonitor {

    public PerformanceMonitor() {

    }

    public double calculateSpeedup(double serialTime,
                                   double parallelTime) {

        if (parallelTime <= 0) {
            return 0;
        }

        return serialTime / parallelTime;
    }

    public double calculateThroughput(int records,
                                      double timeMs) {

        if (timeMs <= 0) {
            return 0;
        }

        return records / (timeMs / 1000.0);
    }

    public double calculateEfficiency(double speedup,
                                      int threadCount) {

        if (threadCount <= 0) {
            return 0;
        }

        return speedup / threadCount;
    }
}