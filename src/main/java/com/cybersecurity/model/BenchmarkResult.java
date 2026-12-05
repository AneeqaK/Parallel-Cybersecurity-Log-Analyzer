
package com.cybersecurity.model;

public class BenchmarkResult {

    private double serialTimeMs;
    private double cpuParallelTimeMs;
    private double cudaKernelTimeMs;
    private double cudaEndToEndTimeMs;

    private int threadCount;
    private int datasetSize;
    private int recordCount;

    private double speedup;
    private double throughput;
    private double efficiency;

    private boolean cudaAvailable;

    private String hardwareDescription;
    private String benchmarkStatus;
    private String processingMode;

    public BenchmarkResult() {
    }

    public double getSerialTimeMs() {
        return serialTimeMs;
    }

    public void setSerialTimeMs(double serialTimeMs) {
        this.serialTimeMs = serialTimeMs;
    }

    public double getCpuParallelTimeMs() {
        return cpuParallelTimeMs;
    }

    public void setCpuParallelTimeMs(double cpuParallelTimeMs) {
        this.cpuParallelTimeMs = cpuParallelTimeMs;
    }

    public double getCudaKernelTimeMs() {
        return cudaKernelTimeMs;
    }

    public void setCudaKernelTimeMs(double cudaKernelTimeMs) {
        this.cudaKernelTimeMs = cudaKernelTimeMs;
    }

    public double getCudaEndToEndTimeMs() {
        return cudaEndToEndTimeMs;
    }

    public void setCudaEndToEndTimeMs(double cudaEndToEndTimeMs) {
        this.cudaEndToEndTimeMs = cudaEndToEndTimeMs;
    }

    public int getThreadCount() {
        return threadCount;
    }

    public void setThreadCount(int threadCount) {
        this.threadCount = threadCount;
    }

    public double getSpeedup() {
        return speedup;
    }

    public void setSpeedup(double speedup) {
        this.speedup = speedup;
    }

    public double getThroughput() {
        return throughput;
    }

    public void setThroughput(double throughput) {
        this.throughput = throughput;
    }

    public double getEfficiency() {
        return efficiency;
    }

    public void setEfficiency(double efficiency) {
        this.efficiency = efficiency;
    }

    public boolean isCudaAvailable() {
        return cudaAvailable;
    }

    public void setCudaAvailable(boolean cudaAvailable) {
        this.cudaAvailable = cudaAvailable;
    }

    public String getHardwareDescription() {
        return hardwareDescription;
    }
    public void setHardwareDescription(String hardwareDescription) {
        this.hardwareDescription = hardwareDescription;
    }
     // COMMIT 25 - Hardware Information Validation

public boolean hasHardwareInformation() {
    return hardwareDescription != null &&
            !hardwareDescription.trim().isEmpty();
}
    public String getBenchmarkStatus() {
        return benchmarkStatus;
    }

    public void setBenchmarkStatus(String benchmarkStatus) {
        this.benchmarkStatus = benchmarkStatus;
    }
    public boolean isBenchmarkCompleted() {
    return benchmarkStatus != null &&
            benchmarkStatus.equalsIgnoreCase("Completed");
}

    public int getDatasetSize() {
        return datasetSize;
    }

    public void setDatasetSize(int datasetSize) {
        this.datasetSize = datasetSize;
    }

    public int getRecordCount() {
        return recordCount;
    }

    public void setRecordCount(int recordCount) {
        this.recordCount = recordCount;
    }

    public String getProcessingMode() {
        return processingMode;
    }

    public void setProcessingMode(String processingMode) {
        this.processingMode = processingMode;
    }

    public String getSummary() {
        return "Speedup: " + speedup +
                ", Throughput: " + throughput +
                ", Efficiency: " + efficiency;
    }

    public String getReportTitle() {
        return "Cybersecurity Log Analyzer Benchmark Report";
    }

    public double calculateSpeedup() {
        if (cpuParallelTimeMs <= 0) {
            return 0;
        }

        speedup = serialTimeMs / cpuParallelTimeMs;
        return speedup;
    }

    public double calculateThroughput() {
        if (serialTimeMs <= 0) {
            return 0;
        }

        throughput = recordCount / (serialTimeMs / 1000.0);
        return throughput;
    }

    public double calculateEfficiency() {
        if (threadCount <= 0) {
            return 0;
        }

        efficiency = speedup / threadCount;
        return efficiency;
    }

    public String getBenchmarkOwner() {
        return "Zahra";
    }

    public String getBenchmarkType() {
        return "Performance Measurement";
    }

    public boolean hasCudaSupport() {
        return cudaAvailable;
    }
    public boolean isCudaTimingValid() {
    return cudaKernelTimeMs >= 0 &&
            cudaEndToEndTimeMs >= 0 &&
            cudaAvailable;
}
public double getCudaPerformanceRatio() {
    if (cudaKernelTimeMs <= 0 || serialTimeMs <= 0) {
        return 0;
    }

    return serialTimeMs / cudaKernelTimeMs;
}
public boolean isValidProcessingMode() {
    return processingMode != null &&
            !processingMode.trim().isEmpty();
}


    public String getProcessingSummary() {
        return processingMode;
    }
    public String getDetailedReport() {
    return "Benchmark Report\n" +
            "Owner: " + getBenchmarkOwner() + "\n" +
            "Dataset: " + datasetSize + "\n" +
            "Records: " + recordCount + "\n" +
            "Threads: " + threadCount + "\n" +
            "Speedup: " + speedup + "\n" +
            "Throughput: " + throughput + "\n" +
            "Efficiency: " + efficiency;
}

    public boolean hasValidDataset() {
        return datasetSize > 0;
    }
    public boolean isBenchmarkValid() {
    return serialTimeMs > 0 &&
            datasetSize > 0 &&
            recordCount > 0 &&
            threadCount > 0;
    }
    public boolean hasValidThreadCount() {
        return threadCount > 0;
    }
public boolean isParallelProcessingValid() {
    return cpuParallelTimeMs > 0 &&
            threadCount > 1;
}

    public boolean hasBenchmarkData() {
        return speedup > 0;
    }
    public String getPerformanceLevel() {
    if (speedup <= 0) {
        return "Not Available";
    }

    if (speedup > 1) {
        return "Improved Performance";
    }

    if (speedup == 1) {
        return "Equal Performance";
    }

    return "Slower Performance";
}

    public String getBenchmarkStatusMessage() {
        return benchmarkStatus;
    }

    public boolean hasThroughputData() {
        return throughput > 0;
    }

    public boolean hasEfficiencyData() {
        return efficiency > 0;
    }

    public boolean hasSpeedupData() {
        return speedup > 0;
    }

    public boolean hasRecordData() {
        return recordCount > 0;
    }

    public boolean hasProcessingMode() {
        return processingMode != null;
    }

    public boolean hasStatus() {
        return benchmarkStatus != null;
    }

    @Override
    public String toString() {
        return "BenchmarkResult{" +
                "serialTimeMs=" + serialTimeMs +
                ", cpuParallelTimeMs=" + cpuParallelTimeMs +
                ", speedup=" + speedup +
                ", throughput=" + throughput +
                ", efficiency=" + efficiency +
                '}';
    }
}
