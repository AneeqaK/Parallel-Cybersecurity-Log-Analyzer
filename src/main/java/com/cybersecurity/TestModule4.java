
package com.cybersecurity;

import com.cybersecurity.performance.PerformanceMonitor;

public class TestModule4 {

    public static void main(String[] args) {

        System.out.println("=== Performance Testing Module ===");
        System.out.println("Initializing Performance Tests...");
        System.out.println("Preparing Benchmark Environment...");

        PerformanceMonitor pm = new PerformanceMonitor();

        pm.startBenchmark();

        runSpeedupTest(pm);
        runThroughputTest(pm);
        runEfficiencyTest(pm);
        runAverageTimeTest(pm);

        pm.stopBenchmark();

        System.out.println("----------------------------");
        System.out.println("All performance tests completed.");
        System.out.println("=== End of Testing Module ===");
        System.out.println("Processing Environment: CPU and CUDA");
    }

    public static void displayModuleTitle() {
        System.out.println("Performance Testing Module");
    }

    public static void runSpeedupTest(PerformanceMonitor pm) {

        System.out.println("Running Speedup Test...");

        double speedup = pm.calculateSpeedup(1000, 500);

        System.out.println("Speedup Result: " + speedup);
        System.out.println("Speedup Test Completed Successfully.");
    }

    public static void runThroughputTest(PerformanceMonitor pm) {

        System.out.println("Running Throughput Test...");

        double throughput = pm.calculateThroughput(10000, 2000);

        System.out.println("Throughput Result: " + throughput);
        System.out.println("Throughput is measured in records per millisecond.");
        System.out.println("Throughput Test Completed Successfully.");
    }

    public static void runEfficiencyTest(PerformanceMonitor pm) {

        System.out.println("Running Efficiency Test...");

        double efficiency = pm.calculateEfficiency(2.0, 4);

        System.out.println("Efficiency Result: " + efficiency);

        if (efficiency > 1) {
            System.out.println("Efficiency exceeds expected range.");
        } else {
            System.out.println("Efficiency is within expected range.");
        }
        System.out.println("Efficiency Test Completed Successfully.");
        System.out.println("Efficiency Test Completed Successfully.");
    }

    public static void runAverageTimeTest(PerformanceMonitor pm) {

        System.out.println("Running Average Time Test...");

        double average = pm.calculateAverageTime(100, 200, 300);

        System.out.println("Average Time Result: " + average);
        System.out.println("Average execution time calculated from three samples.");
    }
}

