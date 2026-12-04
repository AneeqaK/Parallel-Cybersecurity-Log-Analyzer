package com.cybersecurity.loganalyzer;

import com.cybersecurity.loganalyzer.logprocessing.LogReader;
import com.cybersecurity.loganalyzer.model.LogReadResult;

import java.nio.file.Path;

public class LogDatasetTest {

    public static void main(String[] args) {

        LogReader reader = new LogReader();

        testDataset(reader, "test-data/small-logs.csv", "Small");
        testDataset(reader, "test-data/medium-logs.csv", "Medium");
        testDataset(reader, "test-data/large-logs.csv", "Large");
    }

    private static void testDataset(
            LogReader reader, String fileName, String size) {

        System.out.println("\n" + size + " Dataset Test:");

        LogReadResult result = reader.readFile(Path.of(fileName));

        System.out.println(result);

        if (result.getTotalValidRecords() > 0 &&
            result.getTotalRejectedRecords() == 0 &&
            result.getTotalErrors() == 0) {

            System.out.println(size + " Dataset Test Passed.");

        } else {
            throw new AssertionError(size + " Dataset Test Failed.");
        }
    }
}
