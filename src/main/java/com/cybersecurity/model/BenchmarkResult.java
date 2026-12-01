package com.cybersecurity.loganalyzer.model;

public class BenchmarkResult {

    private double serialTimeMs;
    private double cpuParallelTimeMs;
    private double cudaKernelTimeMs;
    private double cudaEndToEndTimeMs;

    private int threadCount;

    private double speedup;
    private double throughput;
    private double efficiency;

    private boolean cudaAvailable;
    private String hardwareDescription;

    public BenchmarkResult() {

    }

    public double getSerialTimeMs() {
        return serialTimeMs;
    }

    public void setSerialTimeMs(double serialTimeMs) {
        this.serialTimeMs = serialTimeMs;
    }
}