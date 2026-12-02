package com.cybersecurity.loganalyzer;

import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.logprocessing.LogReader;

public class LogReaderParseLineTest {
    public static void main(String[] args) {

        LogReader reader = new LogReader();

        System.out.println("Log Reader Parse Line Testing");

        // Valid sample log record
        String validLine =
                "2026-12-01T10:15:30,192.168.1.10,admin,SUCCESS";

        System.out.println("\nValid Log Record Test:");
        System.out.println(validLine);

        LogEntry entry = reader.parseLine(validLine);

        System.out.println("Parsed Username: " + entry.getUsername());
        System.out.println("Test Passed: Valid record parsed successfully.");

        // Invalid IP address test
        String invalidIpLine =
                "2026-12-01T10:20:30,999.168.1.10,admin,SUCCESS";

        System.out.println("\nInvalid IP Address Test:");

        try {
            reader.parseLine(invalidIpLine);
            System.out.println("Test Failed: Invalid IP was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Invalid login status test
        String invalidStatusLine =
                "2026-12-01T10:25:30,192.168.1.10,admin,UNKNOWN";

        System.out.println("\nInvalid Login Status Test:");

        try {
            reader.parseLine(invalidStatusLine);
            System.out.println("Test Failed: Invalid status was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Invalid timestamp test
        String invalidTimestampLine =
                "wrong-date,192.168.1.10,admin,SUCCESS";

        System.out.println("\nInvalid Timestamp Test:");

        try {
            reader.parseLine(invalidTimestampLine);
            System.out.println("Test Failed: Invalid timestamp was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Missing username test
        String missingUsernameLine =
                "2026-12-01T10:30:30,192.168.1.10,,SUCCESS";

        System.out.println("\nMissing Username Test:");

        try {
            reader.parseLine(missingUsernameLine);
            System.out.println("Test Failed: Missing username was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Missing source IP test
        String missingIpLine =
                "2026-12-01T10:35:30,,admin,SUCCESS";

        System.out.println("\nMissing Source IP Test:");

        try {
            reader.parseLine(missingIpLine);
            System.out.println("Test Failed: Missing IP was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Missing login status test
        String missingStatusLine =
                "2026-12-01T10:40:30,192.168.1.10,admin,";

        System.out.println("\nMissing Login Status Test:");

        try {
            reader.parseLine(missingStatusLine);
            System.out.println("Test Failed: Missing status was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Incorrect number of columns test
        String incorrectColumnsLine =
                "2026-12-01T10:45:30,192.168.1.10,admin";

        System.out.println("\nIncorrect Number of Columns Test:");

        try {
            reader.parseLine(incorrectColumnsLine);
            System.out.println("Test Failed: Incorrect columns were accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Empty log record test
        String emptyLine = "";

        System.out.println("\nEmpty Log Record Test:");

        try {
            reader.parseLine(emptyLine);
            System.out.println("Test Failed: Empty record was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // Null log record test
        String nullLine = null;

        System.out.println("\nNull Log Record Test:");

        try {
            reader.parseLine(nullLine);
            System.out.println("Test Failed: Null record was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }

        // IPv4 lower boundary test
        String lowerBoundaryIpLine =
                "2026-12-02T11:00:00,0.0.0.0,admin,SUCCESS";

        System.out.println("\nIPv4 Lower Boundary Test:");

        try {
            LogEntry lowerEntry = reader.parseLine(lowerBoundaryIpLine);

            System.out.println("Parsed IP: " + lowerEntry.getSourceIp());
            System.out.println("Test Passed: Lower boundary IP accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }

        // IPv4 upper boundary test
        String upperBoundaryIpLine =
                "2026-12-02T11:05:00,255.255.255.255,admin,SUCCESS";

        System.out.println("\nIPv4 Upper Boundary Test:");
        try {
            LogEntry upperEntry = reader.parseLine(upperBoundaryIpLine);

            System.out.println("Parsed IP: " + upperEntry.getSourceIp());
            System.out.println("Test Passed: Upper boundary IP accepted.");

        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }
                // IPv4 invalid upper boundary test
        String invalidUpperIpLine =
                "2026-12-02T11:10:00,255.255.255.256,admin,SUCCESS";

        System.out.println("\nIPv4 Invalid Upper Boundary Test:");

        try {
            reader.parseLine(invalidUpperIpLine);
            System.out.println("Test Failed: Invalid upper boundary IP was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }
                // IPv4 invalid lower boundary test
        String invalidLowerIpLine =
                "2026-12-02T11:15:00,-1.0.0.0,admin,SUCCESS";

        System.out.println("\nIPv4 Invalid Lower Boundary Test:");
        try {
            reader.parseLine(invalidLowerIpLine);
            System.out.println("Test Failed: Invalid lower boundary IP was accepted.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Passed: " + e.getMessage());
        }
                // Whitespace handling test
        String whitespaceLine =
                " 2026-12-02T11:20:00 , 192.168.1.20 , admin , SUCCESS ";

        System.out.println("\nWhitespace Handling Test:");

        try {
            LogEntry whitespaceEntry = reader.parseLine(whitespaceLine);

            System.out.println("Parsed IP: " + whitespaceEntry.getSourceIp());
            System.out.println("Parsed Username: " + whitespaceEntry.getUsername());
            System.out.println("Test Passed: Extra spaces handled successfully.");
        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }
                // Login status normalization test
        String lowercaseStatusLine =
                "2026-12-02T11:25:00,192.168.1.30,admin,success";

        System.out.println("\nLogin Status Normalization Test:");

        try {
            LogEntry statusEntry = reader.parseLine(lowercaseStatusLine);

            System.out.println("Normalized Status: " + statusEntry.getStatus());

            if ("SUCCESS".equals(statusEntry.getStatus())) {
                System.out.println("Test Passed: Login status normalized successfully.");
            } 
            else {
                System.out.println("Test Failed: Login status was not normalized.");
            }

        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }
               // Failed login status normalization test
        String failedStatusLine =
                "2026-12-02T11:30:00,192.168.1.40,guest,failed";

        System.out.println("\nFailed Status Normalization Test:");

        try {
            LogEntry failedEntry = reader.parseLine(failedStatusLine);

            System.out.println("Normalized Status: " + failedEntry.getStatus());

            if ("FAILED".equals(failedEntry.getStatus())) {
                System.out.println("Test Passed: Failed status normalized successfully.");
            } else {
                System.out.println("Test Failed: Status was not normalized.");
            }

                // Failed login status normalization test
        String failedStatusLine =
                "2026-12-02T11:30:00,192.168.1.40,guest,failed";

        System.out.println("\nFailed Status Normalization Test:");

        try {
            LogEntry failedEntry = reader.parseLine(failedStatusLine);

            System.out.println("Normalized Status: " + failedEntry.getStatus());

            if ("FAILED".equals(failedEntry.getStatus())) {
                System.out.println("Test Passed: Failed status normalized successfully.");
            } else {
                System.out.println("Test Failed: Status was not normalized.");
            }
        // Failed login status normalization test
        String failedStatusLine =
                "2026-12-02T11:30:00,192.168.1.40,guest,failed";

        System.out.println("\nFailed Status Normalization Test:");

        try {
            LogEntry failedEntry = reader.parseLine(failedStatusLine);

            System.out.println("Normalized Status: " + failedEntry.getStatus());

            if ("FAILED".equals(failedEntry.getStatus())) {
                System.out.println("Test Passed: Failed status normalized successfully.");
            } else {
                System.out.println("Test Failed: Status was not normalized.");
            }

        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }
         // Failed login status normalization test
        String failedStatusLine =
                "2026-12-02T11:30:00,192.168.1.40,guest,failed";

        System.out.println("\nFailed Status Normalization Test:");

        try {
            LogEntry failedEntry = reader.parseLine(failedStatusLine);

            System.out.println("Normalized Status: " + failedEntry.getStatus());

            if ("FAILED".equals(failedEntry.getStatus())) {
                System.out.println("Test Passed: Failed status normalized successfully.");
            } else {
                System.out.println("Test Failed: Status was not normalized.");
            }

        } catch (IllegalArgumentException e) {
            System.out.println("Test Failed: " + e.getMessage());
        }
    }
}
