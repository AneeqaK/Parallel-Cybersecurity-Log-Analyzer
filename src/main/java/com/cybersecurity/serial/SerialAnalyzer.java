package com.cybersecurity.serial;

public class SerialAnalyzer {

    public void analyze()
    {
        long start = System.nanoTime();

        int suspiciousCount = 0;

        for(int i = 0; i < 10000; i++)
        {

        }

        long end = System.nanoTime();

        long executionTime =
                end - start;

        System.out.println(
                executionTime);
    }
}