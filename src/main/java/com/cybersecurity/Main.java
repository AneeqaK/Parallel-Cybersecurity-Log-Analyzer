package com.cybersecurity;

import com.cybersecurity.serial.SerialAnalyzer;
import com.cybersecurity.parallel.CpuParallelAnalyzer;

public class Main {

    public static void main(String[] args) throws Exception
    {
        System.out.println(
                "Application Started");

        SerialAnalyzer analyzer =
                new SerialAnalyzer();

        analyzer.analyze();

        CpuParallelAnalyzer parallel =
                new CpuParallelAnalyzer();

        parallel.startProcessing();

        System.out.println(
                "Application Finished");
    }
}