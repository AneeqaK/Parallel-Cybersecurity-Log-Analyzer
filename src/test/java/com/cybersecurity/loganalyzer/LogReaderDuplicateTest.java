package com.cybersecurity.loganalyzer;

import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.LogReadResult;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class LogReaderDuplicateTest {

    public static void main(String[] args) throws Exception {

        Path file = Files.createTempFile("duplicate-logs", ".csv");

        try {
            String record =
                "2026-12-05T10:00:00,192.168.1.10,hawwa,SUCCESS";

            Files.write(file, List.of(
                "timestamp,sourceIp,username,status",
                record,
                record
            ));

            LogReader reader = new LogReader();
            LogReadResult result = reader.readFile(file);

            System.out.println("\nDuplicate Detection Test:");
            System.out.println(result);

            if (result.getValidRecords().size() == 1 &&
                result.getRejectedRows().size() == 1 &&
                result.getErrors().size() == 1) {

                System.out.println(
                    "Test Passed: Duplicate record detected."
                );

            } else {
                throw new AssertionError(
                    "Duplicate detection test failed."
                );
            }

        } finally {
            Files.deleteIfExists(file);
        }
    }
}
