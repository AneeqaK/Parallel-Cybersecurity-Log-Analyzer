package com.cybersecurity.loganalyzer;
import com.cybersecurity.loganalyzer.model.LogReadResult;

import java.nio.file.Path;

import com.cybersecurity.loganalyzer.logprocessing.LogReader;

public class LogReaderTest {

    public static void main(String[] args) {
    
        LogReader reader = new LogReader();

        Path file =Path.of("test-data/sample.csv");
        LogReadResult result = reader.readFile(file);
        System.out.println("Log File Reading Test");
        System.out.println("---------------------");
        System.out.println(result);
        System.out.println("Valid Records: " +
        result.getTotalValidRecords());
        System.out.println("Rejected Records: " +
        result.getTotalRejectedRecords());
        System.out.println("Total Errors: " +
        result.getTotalErrors());
        }
}