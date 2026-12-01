package com.cybersecurity;

import com.cybersecurity.serial.SerialAnalyzer;
import com.cybersecurity.parallel.CpuParallelAnalyzer;

public class Main {

    public static void main(String[] args)
    {
        SerialAnalyzer analyzer =
                new SerialAnalyzer();

        analyzer.analyze();

        CpuParallelAnalyzer parallel =
                new CpuParallelAnalyzer();

        parallel.startProcessing();
    }
}