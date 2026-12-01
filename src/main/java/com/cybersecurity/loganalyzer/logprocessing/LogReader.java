package com.cybersecurity.loganalyzer.logprocessing;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.List;
import com.cybersecurity.loganalyzer.model.LogReadResult;
import java.time.LocalDateTime;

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

        if (!fileName.endsWith(".csv") && !fileName.endsWith(".txt")) {
            result.addError("Unsupported file format. Only CSV and TXT are allowed.");
            return result;
        }

        // Check whether the file is empty
        try {
            if (Files.size(file) == 0) {
                result.addError("The selected file is empty.");
                return result;
            }
        } catch (IOException e) {
            result.addError("Unable to check file size: " + e.getMessage());
            return result;
        }

        // Read file using UTF-8 encoding
        try {
            List<String> lines = Files.readAllLines(
                    file,
                    StandardCharsets.UTF_8
            );
            System.out.println("Total lines read: " + lines.size());
            for (int i = 1; i < lines.size(); i++) {
    String line = lines.get(i);

String[] fields = line.split(",");
if (fields.length != 4) {
    result.addRejectedRow(line);
    result.addError("Invalid number of columns: " + line);
    continue;
}
    LocalDateTime timestamp;

try {
    timestamp = LocalDateTime.parse(fields[0].trim());
} catch (Exception e) {
    result.addRejectedRow(line);
    result.addError("Invalid timestamp: " + fields[0]);
    continue;
}
}
        String sourceIp = fields[1].trim();

if (!sourceIp.matches(
        "^(\\d{1,3}\\.){3}\\d{1,3}$")) {
    result.addRejectedRow(line);
    result.addError("Invalid IP address: " + sourceIp);
    continue;
}
        String username = fields[2];
        String status = fields[3].trim().toUpperCase();
        LogEntry entry = new LogEntry(
        timestamp, sourceIp, username, status, line
);

result.addValidRecord(entry);

System.out.println("Timestamp: " + fields[0]);
System.out.println("Source IP: " + fields[1]);
System.out.println("Username: " + fields[2]);
System.out.println("Status: " + fields[3]);

System.out.println("--------------------");

}

        } catch (IOException e) {
            result.addError("Unable to read file: " + e.getMessage());
            return result;
        }

        return result;
    }
}
