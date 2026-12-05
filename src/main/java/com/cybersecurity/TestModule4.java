
package com.cybersecurity;

import com.cybersecurity.performance.PerformanceMonitor;

public class TestModule4 {

    public static void main(String[] args) {

        System.out.println("=== Performance Testing Module ===");

        PerformanceMonitor pm = new PerformanceMonitor();

        System.out.println("Running Speedup Test...");
        System.out.println(
                "Speedup = " +
                pm.calculateSpeedup(1000, 500));

        System.out.println("Running Throughput Test...");
        System.out.println(
                "Throughput = " +
                pm.calculateThroughput(10000, 2000));

        System.out.println("Running Efficiency Test...");
        System.out.println(
                "Efficiency = " +
                pm.calculateEfficiency(2.0, 4));

        System.out.println("Running Average Time Test...");
        System.out.println(
                "Average Time = " +
                pm.calculateAverageTime(100, 200, 300));

        pm.startBenchmark();

        System.out.println("----------------------------");
        System.out.println("All performance tests completed.");
        System.out.println("=== End of Testing Module ===");
        System.out.println("Processing Environment: CPU and CUDA");

        pm.stopBenchmark();
    }

    public static void displayModuleTitle() {
        System.out.println("Performance Testing Module");
    }

    public static void runSpeedupTest(PerformanceMonitor pm) {
        System.out.println("Running Speedup Test...");
        double speedup = pm.calculateSpeedup(1000, 500);
        System.out.println("Speedup Result: " + speedup);
    }

    public static void runThroughputTest(PerformanceMonitor pm) {
        System.out.println("Running Throughput Test...");
        double throughput = pm.calculateThroughput(10000, 2000);
        System.out.println("Throughput Result: " + throughput);
    }
        public static void runEfficiencyTest(PerformanceMonitor pm) {
        System.out.println("Running Efficiency Test...");
        double efficiency = pm.calculateEfficiency(2.0, 4);
        System.out.println("Efficiency Result: " + efficiency);
    }
}
