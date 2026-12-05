
package com.cybersecurity.loganalyzer;

import com.cybersecurity.loganalyzer.model.LogReadResult;
import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.logprocessing.LogReader;

import java.nio.file.Path;

public class LogReaderTest {

    public static void main(String[] args) {

        LogReader reader = new LogReader();

        Path file = Path.of("test-data/sample.csv");
        LogReadResult result = reader.readFile(file);

        System.out.println("Log File Reading Test");
        System.out.println("---------------------");
        System.out.println(result);

        System.out.println("Valid Records: " + result.getTotalValidRecords());
        System.out.println("Rejected Records: " + result.getTotalRejectedRecords());
        System.out.println("Total Errors: " + result.getTotalErrors());

        System.out.println("\nRejected Rows:");
        for (String row : result.getRejectedRows()) {
            System.out.println(row);
        }

        System.out.println("\nError Details:");
        for (String error : result.getErrors()) {
            System.out.println(error);
        }

        // Missing file test
        System.out.println("\nMissing File Test:");
        LogReadResult missingResult =
                reader.readFile(Path.of("test-data/missing.csv"));

        System.out.println(missingResult);

        if (missingResult.getTotalErrors() > 0) {
            System.out.println("Test Passed: Missing file detected.");
        } else {
            System.out.println("Test Failed: Missing file was accepted.");
        }

        // Empty CSV file test
        System.out.println("\nEmpty CSV File Test:");
        LogReadResult emptyResult =
                reader.readFile(Path.of("test-data/empty.csv"));

        System.out.println(emptyResult);

        if (emptyResult.getTotalErrors() > 0) {
            System.out.println("Test Passed: Empty CSV file detected.");
        } else {
            System.out.println("Test Failed: Empty CSV file was accepted.");
        }

        // Unsupported file format test
        System.out.println("\nUnsupported File Format Test:");
        LogReadResult unsupportedResult =
                reader.readFile(Path.of("test-data/unsupported.json"));

        System.out.println(unsupportedResult);

        if (unsupportedResult.getTotalErrors() > 0) {
            System.out.println("Test Passed: Unsupported file format detected.");
        } else {
            System.out.println("Test Failed: Unsupported file format was accepted.");
        }

        // Invalid CSV header test
        System.out.println("\nInvalid CSV Header Test:");
        LogReadResult headerResult =
                reader.readFile(Path.of("test-data/invalid-header.csv"));

        System.out.println(headerResult);

        if (headerResult.getTotalErrors() > 0) {
            System.out.println("Test Passed: Invalid CSV header detected.");
        } else {
            System.out.println("Test Failed: Invalid CSV header was accepted.");
        }

        // Run individual tests
        testParseLine(reader);
        testHasErrors();
        testTxtFileSupport(reader);
        testStatusNormalization(reader);
        testHeaderOnlyFile(reader);
        testBlankLineHandling(reader);
    }

    // Test individual log record parsing
    public static void testParseLine(LogReader reader) {

        System.out.println("\nDedicated Log Record Parsing Tests");
        System.out.println("----------------------------------");

        System.out.println("\nValid Record Test:");

        try {
            LogEntry entry = reader.parseLine(
                "2026-12-03T10:30:00,192.168.1.10,hawwa,SUCCESS"
            );

            System.out.println("Timestamp: " + entry.getTimestamp());
            System.out.println("Source IP: " + entry.getSourceIp());
            System.out.println("Username: " + entry.getUsername());
            System.out.println("Status: " + entry.getStatus());
            System.out.println("Test Passed: Valid record parsed.");

        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }

        testInvalidRecord(reader, "Invalid IP Test",
            "2026-12-03T10:30:00,999.168.1.10,hawwa,SUCCESS");

        testInvalidRecord(reader, "Invalid Timestamp Test",
            "invalid-date,192.168.1.10,hawwa,SUCCESS");

        testInvalidRecord(reader, "Missing Username Test",
            "2026-12-03T10:30:00,192.168.1.10,,SUCCESS");

        testInvalidRecord(reader, "Invalid Login Status Test",
            "2026-12-03T10:30:00,192.168.1.10,hawwa,UNKNOWN");

        testInvalidRecord(reader, "Incorrect Columns Test",
            "2026-12-03T10:30:00,192.168.1.10,hawwa");

        testInvalidRecord(reader, "Empty Record Test", "");
                testInvalidRecord(reader, "Missing Timestamp Test",
            ",192.168.1.10,hawwa,SUCCESS");

        testInvalidRecord(reader, "Missing IP Test",
            "2026-12-03T10:30:00,,hawwa,SUCCESS");

        testInvalidRecord(reader, "Missing Status Test",
            "2026-12-03T10:30:00,192.168.1.10,hawwa,");

        testInvalidRecord(reader, "Extra Columns Test",
            "2026-12-03T10:30:00,192.168.1.10,hawwa,SUCCESS,EXTRA");
    }

    // Check whether an invalid record is rejected
    private static void testInvalidRecord(
            LogReader reader, String testName, String line) {

        System.out.println("\n" + testName + ":");

        try {
            reader.parseLine(line);
            System.out.println("Test Failed: Invalid record was accepted.");

        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }
    }

    // Test error status checking
    public static void testHasErrors() {

        System.out.println("\nError Status Test:");

        LogReadResult result = new LogReadResult();

        if (!result.hasErrors()) {
            System.out.println("Test Passed: No errors detected.");
        } else {
            System.out.println("Test Failed: Unexpected errors found.");
        }

        result.addError("Sample processing error");

        if (result.hasErrors()) {
            System.out.println("Test Passed: Errors detected.");
        } else {
            System.out.println("Test Failed: Error was not detected.");
        }
    }

    // Test TXT file support
    public static void testTxtFileSupport(LogReader reader) {

        System.out.println("\nTXT File Support Test:");

        Path txtFile = Path.of("test-data/sample.txt");
        LogReadResult result = reader.readFile(txtFile);

        System.out.println(result);

        if (result.getTotalValidRecords() == 1 && !result.hasErrors()) {
            System.out.println("Test Passed: TXT file read successfully.");
        } else {
            System.out.println("Test Failed: TXT file could not be read.");
        }
    }

    // Test login status normalization
    public static void testStatusNormalization(LogReader reader) {

        System.out.println("\nLogin Status Normalization Test:");

        LogEntry entry = reader.parseLine(
            "2026-12-04T09:45:00,192.168.1.30,hawwa,success"
        );

        System.out.println("Normalized Status: " + entry.getStatus());

        if (entry.getStatus().equals("SUCCESS")) {
            System.out.println("Test Passed: Login status normalized.");
        } else {
            System.out.println("Test Failed: Login status not normalized.");
        }
    }

    // Test file containing only a header
    public static void testHeaderOnlyFile(LogReader reader) {

        System.out.println("\nHeader Only File Test:");

        Path file = Path.of("test-data/header-only.csv");
        LogReadResult result = reader.readFile(file);

        System.out.println(result);

        if (result.hasErrors()) {
            System.out.println("Test Passed: Header-only file detected.");
        } else {
            System.out.println("Test Failed: Empty dataset was not detected.");
        }
    }

    // Test blank line handling
    public static void testBlankLineHandling(LogReader reader) {

        System.out.println("\nBlank Line Handling Test:");

        try {
            reader.parseLine("");
            System.out.println("Test Failed: Blank line was accepted.");

        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: Blank line was rejected.");
        }
    }
}
