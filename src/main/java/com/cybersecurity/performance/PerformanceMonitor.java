
package com.cybersecurity.performance;

import com.cybersecurity.model.BenchmarkResult;

public class PerformanceMonitor {

    public double calculateSpeedup(
            double serialTime,
            double parallelTime) {

        if (parallelTime <= 0) {
            return 0;
        }

        return serialTime / parallelTime;
    }

    public String getSerialPerformanceStatus(double timeMs) {
        if (timeMs <= 0) {
            return "Invalid Serial Time";
        }

        return "Serial Benchmark Available";
    }

    public boolean isSerialTimeValid(double serialTime) {
        return serialTime > 0;
    }

    public boolean isParallelTimeValid(double parallelTime) {
        return parallelTime > 0;
    }

    public double calculateThroughput(
            int records,
            double timeMs) {

        if (timeMs <= 0) {
            return 0;
        }

        return records / (timeMs / 1000.0);
    }

    public String getThroughputUnit() {
        return "Records Per Second";
    }

    public double calculateEfficiency(
            double speedup,
            int threadCount) {

        if (threadCount <= 0) {
            return 0;
        }

        return speedup / threadCount;
    }

    public String getEfficiencyStatus(double efficiency) {
        if (efficiency >= 0.8) {
            return "High Efficiency";
        }

        if (efficiency >= 0.5) {
            return "Moderate Efficiency";
        }

        return "Low Efficiency";
    }

    public double calculateAverageTime(
            double run1,
            double run2,
            double run3) {

        if (run1 < 0 || run2 < 0 || run3 < 0) {
            return 0;
        }

        return (run1 + run2 + run3) / 3;
    }

    public String getExecutionSummary(
            double serialTime,
            double parallelTime) {

        return "Serial Time: " + serialTime +
                " ms, Parallel Time: " +
                parallelTime + " ms";
    }
public String getTimingComparison(
        double serialTime,
        double parallelTime) {

    return "Serial: " + serialTime +
            " ms | Parallel: " + parallelTime + " ms";
}
    public void startBenchmark() {
        System.out.println("Benchmark Started");
    }

    public String getStartMessage() {
        return "Performance Benchmark Initialized";
    }

    public void stopBenchmark() {
        System.out.println("Benchmark Finished");
    }

    public String getStopMessage() {
        return "Performance Benchmark Stopped";
    }

    public BenchmarkResult createBenchmarkResult() {

        BenchmarkResult result = new BenchmarkResult();

        result.setBenchmarkStatus("READY");

        return result;
    }

    public BenchmarkResult compare() {

        BenchmarkResult result = new BenchmarkResult();

        result.setBenchmarkStatus("BENCHMARK COMPLETED");
        result.setProcessingMode("CPU PARALLEL");

        return result;
    }

    public String comparePerformance(
            double serialTime,
            double parallelTime) {

        if (serialTime <= 0 || parallelTime <= 0) {
            return "Invalid Timing Data";
        }

        return parallelTime < serialTime
                ? "Parallel Processing is Faster"
                : "Serial Processing is Faster";
    }

    public void exportCSV() {
        System.out.println("CSV Export Completed");
    }

    public String getMonitorName() {
        return "Performance Monitor";
    }

    public String getCPUMode() {
        return "CPU Based Processing";
    }

    public String getModuleOwner() {
        return "Zahra";
    }

    public String getModuleVersion() {
        return "1.0";
    }
     public String getModuleDescription() {
    return "Performance monitoring for " +
            "cybersecurity log analysis";
}
    public boolean isBenchmarkReady() {
        return true;
    }

    public String getBenchmarkMessage() {
        return "Benchmark Ready";
    }
      public String getCompletionMessage() {
    return "Performance analysis completed successfully";
}
    public boolean isDatasetReady(int records) {
        return records > 0;
    }
    public boolean validateBenchmarkInput(
        int records,
        int threads) {

    return records > 0 && threads > 0;
}

    public String getExportStatus() {
        return "CSV Export Ready";
    }

    public boolean canExport() {
        return true;
    }

    public String getBenchmarkType() {
        return "Performance Analysis";
    }

    public String getAnalysisMode() {
        return "CPU Parallel";
    }
    public boolean isAnalysisModeValid(String mode) {
    return mode != null && !mode.trim().isEmpty();
}
}
