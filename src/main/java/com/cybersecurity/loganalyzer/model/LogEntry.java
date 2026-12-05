
package com.cybersecurity.loganalyzer.model;

import java.time.Instant;

/**
 * Represents a single login event recorded by the cybersecurity
 * log analyzer.
 *
 * Stores the event timestamp, source IP address, username,
 * login status, and original raw log line.
 *
 * Provides helper methods to identify successful and failed
 * login attempts.
 */
public class LogEntry {

    // Login status constants
    public static final String SUCCESS = "SUCCESS";
    public static final String FAILED = "FAILED";

    // Login event fields
    private Instant timestamp;
    private String sourceIp;
    private String username;
    private String status;
    private String rawLine;

    // Constructor
    public LogEntry(Instant timestamp, String sourceIp,
                    String username, String status, String rawLine) {

        // Validate timestamp
        if (timestamp == null) {
            throw new IllegalArgumentException("Timestamp cannot be null.");
        }

        // Validate source IP
        if (sourceIp == null || sourceIp.isBlank()) {
            throw new IllegalArgumentException("Source IP cannot be empty.");
        }

        // Validate username
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be empty.");
        }

        // Validate login status
        if (status == null ||
            (!status.equalsIgnoreCase(SUCCESS) &&
             !status.equalsIgnoreCase(FAILED))) {
            throw new IllegalArgumentException("Status must be SUCCESS or FAILED.");
        }

        // Initialize fields
        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.username = username;
        this.status = status;
        this.rawLine = rawLine;
    }

    // Timestamp getter
    public Instant getTimestamp() {
        return timestamp;
    }

    // Source IP getter
    public String getSourceIp() {
        return sourceIp;
    }

    // Username getter
    public String getUsername() {
        return username;
    }

    // Status getter
    public String getStatus() {
        return status;
    }

    // Raw line getter
    public String getRawLine() {
        return rawLine;
    }

    // Check successful login
    public boolean isSuccessful() {
        return SUCCESS.equals(status);
    }

    // Check failed login
    public boolean isFailed() {
        return FAILED.equals(status);
    }
}
