package com.cybersecurity;

import com.cybersecurity.serial.SerialAnalyzer;
import com.cybersecurity.parallel.CpuParallelAnalyzer;
import com.cybersecurity.cuda.CudaAnalyzer;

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

        CudaAnalyzer cuda =
                new CudaAnalyzer();

        cuda.startCudaProcessing();

        System.out.println(
                "Application Finished");
    }
}