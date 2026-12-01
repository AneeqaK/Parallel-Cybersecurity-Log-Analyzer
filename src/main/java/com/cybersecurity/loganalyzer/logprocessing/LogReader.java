
package com.cybersecurity.loganalyzer.logprocessing;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.time.LocalDateTime;

import com.cybersecurity.loganalyzer.model.LogReadResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

public class LogReader {

    public LogReadResult readFile(Path file) {

        LogReadResult result = new LogReadResult();

        // Check whether the file path is valid
        if (file == null || !Files.exists(file)) {
            result.addError("File does not exist: " + file);
            return result;
        }

        // Check supported file formats
        String fileName = file.toString().toLowerCase();

        if (!fileName.endsWith(".csv") &&
            !fileName.endsWith(".txt")) {
            result.addError(
                "Unsupported file format. Only CSV and TXT are allowed."
            );
            return result;
        }

        // Check whether the file is empty
        try {
            if (Files.size(file) == 0) {
                result.addError("The selected file is empty.");
                return result;
            }
        } catch (IOException e) {
            result.addError(
                "Unable to check file size: " + e.getMessage()
            );
            return result;
        }

        // Read file using UTF-8 encoding
        try {
            List<String> lines = Files.readAllLines(
                file,
                StandardCharsets.UTF_8
            );

            System.out.println("Total lines read: " + lines.size());
            // Validate CSV header
String expectedHeader = "timestamp,sourceIp,username,status";

String actualHeader = lines.get(0).replace("\uFEFF", "").trim();

if (!actualHeader.equalsIgnoreCase(expectedHeader)) {
    result.addError("Invalid CSV header. Expected: timestamp,sourceIp,username,status");
    return result;
}

            // Skip CSV header
            for (int i = 1; i < lines.size(); i++) {

                String line = lines.get(i);
                String[] fields = line.split(",", -1);
                // Check for empty required fields
boolean hasEmptyField = false;

for (String field : fields) {
    if (field.trim().isEmpty()) {
        hasEmptyField = true;
        break;
    }
}

if (hasEmptyField) {
    result.addRejectedRow(line);
    result.addError("Missing required field: " + line);
    continue;
}

                // Validate column count
                if (fields.length != 4) {
                    result.addRejectedRow(line);
                    result.addError("Invalid number of columns: " + line);
                    continue;
                }

                // Validate timestamp
                LocalDateTime timestamp;

                try {
                    timestamp = LocalDateTime.parse(fields[0].trim());
                } catch (Exception e) {
                    result.addRejectedRow(line);
                    result.addError("Invalid timestamp: " + fields[0]);
                    continue;
                }

                // Extract and validate IP address
                String sourceIp = fields[1].trim();

               if (!isValidIPv4(sourceIp)) {
    result.addRejectedRow(line);
    result.addError("Invalid IP address: " + sourceIp);
    continue;
}
                // Extract username and status
                String username = fields[2].trim();
                // Validate username
if (username.isEmpty()) {
    result.addRejectedRow(line);
    result.addError("Username cannot be empty: " + line);
    continue;
}
                String status = fields[3].trim().toUpperCase();
                // Validate login status
if (!status.equals("SUCCESS") && !status.equals("FAILED")) {
    result.addRejectedRow(line);
    result.addError("Invalid login status: " + status);
    continue;
}

                // Create LogEntry object
                LogEntry entry = new LogEntry(
                    timestamp, sourceIp, username, status, line
                );

                result.addValidRecord(entry);

                System.out.println("Timestamp: " + timestamp);
                System.out.println("Source IP: " + sourceIp);
                System.out.println("Username: " + username);
                System.out.println("Status: " + status);
                System.out.println("--------------------");
            }

        } catch (IOException e) {
            result.addError("Unable to read file: " + e.getMessage());
            return result;
        }

        return result;
    }
    // Check whether an IP address is a valid IPv4 address
private boolean isValidIPv4(String ip) {

    String[] parts = ip.split("\\.", -1);

    if (parts.length != 4) {
        return false;
    }

    for (String part : parts) {

        if (part.isEmpty()) {
            return false;
        }

        try {
            int number = Integer.parseInt(part);

            if (number < 0 || number > 255) {
                return false;
            }

        } catch (NumberFormatException e) {
            return false;
        }
    }

    return true;
}
}

