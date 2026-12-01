
package com.cybersecurity.loganalyzer.model;

import java.time.LocalDateTime;

public class LogEntry {

    private LocalDateTime timestamp;
    private String sourceIp;
    private String username;
    private String status;
    private String rawLine;

    public LogEntry(LocalDateTime timestamp,
                    String sourceIp,
                    String username,
                    String status,
                    String rawLine) {

        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.username = username;
        this.status = status;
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
