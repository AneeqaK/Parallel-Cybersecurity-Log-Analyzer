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
public double calculateThroughput(
        int records,
        double timeMs) {

    if (timeMs <= 0) {
        return 0;
    }

    return records / (timeMs / 1000.0);
}

}