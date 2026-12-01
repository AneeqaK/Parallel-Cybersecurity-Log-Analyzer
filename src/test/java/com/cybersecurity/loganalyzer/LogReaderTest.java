package com.cybersecurity.loganalyzer;
import com.cybersecurity.loganalyzer.model.LogReadResult;

import java.nio.file.Path;

import com.cybersecurity.loganalyzer.logprocessing.LogReader;

public class LogReaderTest {

    public static void main(String[] args) {

        LogReader reader = new LogReader();

        import java.nio.file.Path;
        Path file =Path.of("test-data/sample.csv");
        LogReadResult result = reader.readFile(file);
        System.out.println("Log File Reading Test");
        }
}