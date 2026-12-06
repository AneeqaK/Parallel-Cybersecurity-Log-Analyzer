
package com.cybersecurity.loganalyzer.model;

import java.time.LocalDateTime;
import java.time.Instant;
import java.time.ZoneOffset;

public class LogEntry {

    public static final String SUCCESS = "SUCCESS";
    public static final String FAILED = "FAILED";

    private LocalDateTime timestamp;
    private String sourceIp;
    private String username;
    private String status;
    private String rawLine;

    public LogEntry(Instant timestamp,
                    String sourceIp,
                    String username,
                    String status,
                    String rawLine) {

        this(timestamp == null ? (LocalDateTime) null :
                LocalDateTime.ofInstant(timestamp, ZoneOffset.UTC),
                sourceIp, username, status, rawLine);
    }
    public LogEntry(LocalDateTime timestamp,
                    String sourceIp,
                    String username,
                    String status,
                    String rawLine) {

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
                (!status.equalsIgnoreCase(SUCCESS) &&
                 !status.equalsIgnoreCase(FAILED))) {
            throw new IllegalArgumentException("Status must be SUCCESS or FAILED.");
        }

        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.username = username;
        this.status = status.toUpperCase();
        this.rawLine = rawLine;
    }

    public LocalDateTime getTimestamp() {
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

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public void setRawLine(String rawLine) {
        this.rawLine = rawLine;
    }

    @Override
    public String toString() {
        return "LogEntry{" +
                "timestamp=" + timestamp +
                ", sourceIp='" + sourceIp + '\'' +
                ", username='" + username + '\'' +
                ", status='" + status + '\'' +
                '}';
    }
}
