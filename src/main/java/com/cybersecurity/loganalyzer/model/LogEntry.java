package com.cybersecurity.loganalyzer.model;

import java.time.Instant;

/**
 * Represents a login event.
 */
public class LogEntry {
    public static final String SUCCESS = "SUCCESS";
    public static final String FAILED = "FAILED";
     private Instant timestamp;
     private String sourceIp;
     private String username;
     private String status;
     private String rawLine;

 public LogEntry(Instant timestamp, String sourceIp,
                String username, String status, String rawLine) {
                    if (timestamp == null) {
    throw new IllegalArgumentException("Timestamp cannot be null.");
}
if (sourceIp == null || sourceIp.isBlank()) {
    throw new IllegalArgumentException("Source IP cannot be empty.");
}
if (username == null || username.isBlank()) {
    throw new IllegalArgumentException("Username cannot be empty.");
}
if (status == null ||
    (!status.equalsIgnoreCase("SUCCESS") &&
     !status.equalsIgnoreCase("FAILED"))) {
    throw new IllegalArgumentException("Status must be SUCCESS or FAILED.");
}
                    
}
                    this.timestamp = timestamp;
                    this.sourceIp = sourceIp;
                    this.username = username;
                    this.status = status;
                    this.rawLine = rawLine;
                    
                    public Instant getTimestamp() {
    return timestamp;
}
public String getSourceIp() {
    return sourceIp;
}
public String getUsername() {
    return username;
}
public String getStatus() {
    return status;
}
public String getRawLine() {
    return rawLine;
}
public boolean isSuccessful() {
    return SUCCESS.equals(status);
}
public boolean isFailed() {
    return FAILED.equals(status);
}
}
