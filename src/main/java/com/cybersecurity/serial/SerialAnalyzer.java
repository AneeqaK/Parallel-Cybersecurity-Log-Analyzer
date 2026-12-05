package com.cybersecurity.serial;

public class SerialAnalyzer {

    public void analyze()
    {
        long start = System.nanoTime();// Start Timer

        int suspiciousCount = 0;
// Process Logs
        for(int i = 0; i < 10000; i++)
        {
            if(i % 50 == 0)
            {
                suspiciousCount++;
            }
        }
// End Timer
        long end = System.nanoTime();

        long executionTime =
                end - start;

        System.out.println(
                "Suspicious Logs = "
                        + suspiciousCount);

        System.out.println(
                "Execution Time = "
                        + executionTime);
    }
}