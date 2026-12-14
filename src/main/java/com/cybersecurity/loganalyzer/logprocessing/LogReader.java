package com.cybersecurity.loganalyzer.logprocessing;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.io.BufferedReader;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.model.LogReadResult;
public class LogReader {
    public LogReadResult readFile(Path file) {
        LogReadResult result = new LogReadResult();
        // Validate file path
        if (file == null || !Files.exists(file)) {
            result.addError("File does not exist: " + file);
            return result;
        }
        // Validate supported file format
        String fileName = file.toString().toLowerCase();
        if (!fileName.endsWith(".csv") &&
            !fileName.endsWith(".txt") &&
            !fileName.endsWith(".log")) {
            result.addError(
                "Unsupported file format. Only CSV, TXT and LOG are allowed."
            );
            return result;
        }
        // Check empty file
        try {
            if (Files.size(file) == 0) {
                result.addError("The selected file is empty.");
                return result;
            }
        } catch (IOException e) {
            result.addError("Unable to check file size: " + e.getMessage());
            return result;
        }
        // Linux SSH authentication logs (auth.log) use their own parser
        if (fileName.endsWith(".log")) {
            return new AuthLogReader().read(file);
        }
        // Read file line by line using UTF-8
        try (BufferedReader reader = Files.newBufferedReader(
                file, StandardCharsets.UTF_8)) {
            // Read and validate the header
            String expectedHeader =
                    "timestamp,sourceIp,username,status";
            String actualHeader = reader.readLine();
            if (actualHeader == null) {
                result.addError("The selected file is empty.");
                return result;
            }
            actualHeader =
                    actualHeader.replace("\uFEFF", "").trim();
            if (!actualHeader.equalsIgnoreCase(expectedHeader)) {
                result.addError(
                        "Invalid CSV header. Expected: " + expectedHeader
                );
                return result;
            }
            // Read the first log record
            String line = reader.readLine();
            if (line == null) {
                result.addError(
                        "The file contains a header but no log records."
                );
                return result;
            }
            // Track already processed log records
            Set<String> processedRecords = new HashSet<>();
            // Process records one by one
            while (line != null) {
                try {
                    LogEntry entry = parseLine(line);
                    // Check for duplicate records
                    String normalizedRecord =
                            entry.getTimestamp() + "," +
                            entry.getSourceIp() + "," +
                            entry.getUsername().trim() + "," +
                            entry.getStatus();
                    if (!processedRecords.add(normalizedRecord)) {
                        result.addRejectedRow(line);
                        result.addError(
                                "Duplicate log record detected: " + line
                        );
                    } else {
                        result.addValidRecord(entry);
                    }
                } catch (IllegalArgumentException e) {
                    result.addRejectedRow(line);
                    result.addError(e.getMessage());
                }
                line = reader.readLine();
            }
        } catch (IOException e) {
            result.addError("Unable to read file: " + e.getMessage());
        }
        return result;
    }

    // Parse and validate one log record
    public LogEntry parseLine(String line) {

        if (line == null || line.trim().isEmpty()) {
            throw new IllegalArgumentException(
                "Log record cannot be empty."
            );
        }

        String[] fields = line.split(",", -1);

        // Validate column count
        if (fields.length != 4) {
            throw new IllegalArgumentException(
                "Invalid number of columns: " + line
            );
        }

        // Validate required fields
        for (String field : fields) {
            if (field.trim().isEmpty()) {
                throw new IllegalArgumentException(
                    "Missing required field: " + line
                );
            }
        }

        // Validate timestamp
        LocalDateTime timestamp;

        try {
            timestamp = LocalDateTime.parse(fields[0].trim());
        } catch (Exception e) {
            throw new IllegalArgumentException(
                "Invalid timestamp: " + fields[0]
            );
        }

        // Validate IPv4 address
        String sourceIp = fields[1].trim();

        if (!isValidIPv4(sourceIp)) {
            throw new IllegalArgumentException(
                "Invalid IP address: " + sourceIp
            );
        }

        // Validate username
        String username = fields[2].trim();

        // Validate login status
        String status = fields[3].trim().toUpperCase();

        if (!status.equals("SUCCESS") &&
            !status.equals("FAILED")) {
            throw new IllegalArgumentException(
                "Invalid login status: " + status
            );
        }

        return new LogEntry(
            timestamp, sourceIp, username, status, line
        );
    }

    // Validate IPv4 address
    private boolean isValidIPv4(String ip) {

        String[] parts = ip.split("\\.", -1);

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {

            if (!part.matches("\\d{1,3}")) {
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