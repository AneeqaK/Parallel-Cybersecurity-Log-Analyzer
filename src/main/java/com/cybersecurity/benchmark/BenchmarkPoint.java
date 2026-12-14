package com.cybersecurity.benchmark;

/** One row of benchmark output: a thread count and its measured performance. */
public final class BenchmarkPoint {
    private final int threads;       // 0 = serial baseline
    private final double millis;     // median time
    private final double speedup;    // serial / this
    private final double efficiency; // speedup / threads
    private final int alerts;
    private final boolean sameAsSerial;
    private final double threadingGain; // time(same partitions, 1 worker) / time(k workers)

    public BenchmarkPoint(int threads, double millis, double speedup,
                          double efficiency, int alerts, boolean sameAsSerial,
                          double threadingGain) {
        this.threads = threads;
        this.millis = millis;
        this.speedup = speedup;
        this.efficiency = efficiency;
        this.alerts = alerts;
        this.sameAsSerial = sameAsSerial;
        this.threadingGain = threadingGain;
    }

    public int getThreads() { return threads; }
    public String getLabel() { return threads == 0 ? "Serial" : threads + " thread" + (threads > 1 ? "s" : ""); }
    public double getMillis() { return millis; }
    public double getSpeedup() { return speedup; }
    public double getEfficiency() { return efficiency; }
    public int getAlerts() { return alerts; }
    public boolean isSameAsSerial() { return sameAsSerial; }
    public double getThreadingGain() { return threadingGain; }
}
