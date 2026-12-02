package com.cybersecurity.loganalyzer;

import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.LogEntry;

public class LogReaderParseLineTest {

    public static void main(String[] args) {

        LogReader reader = new LogReader();

        System.out.println("Log Reader Parse Line Testing");

        // Valid sample log record
        String validLine =
                "2026-12-01T10:15:30,192.168.1.10,admin,SUCCESS";

        System.out.println("Sample Log Record:");
        System.out.println(validLine);
        LogEntry entry = reader.parseLine(validLine);

System.out.println("Parsed Username: " + entry.getUsername());
    }
}