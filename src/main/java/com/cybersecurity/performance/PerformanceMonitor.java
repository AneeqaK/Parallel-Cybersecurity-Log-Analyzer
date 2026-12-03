package com.cybersecurity.performance;

public class PerformanceMonitor {
    public double calculateSpeedup(
        double serialTime,
        double parallelTime) {

    if (parallelTime <= 0) {
        return 0;
    }

    return serialTime / parallelTime;
}

}