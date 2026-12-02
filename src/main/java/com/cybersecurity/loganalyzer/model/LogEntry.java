package com.cybersecurity.loganalyzer.model;

import java.time.Instant;

/**
 * Represents a login event.
 */
public class LogEntry {
     private Instant timestamp;
     private String sourceIp;
     private String username;
     private String status;
     private String rawLine;
 public LogEntry(Instant timestamp, String sourceIp,
                String username, String status, String rawLine) {
                    this.timestamp = timestamp;
                    this.sourceIp = sourceIp;
                    this.username = username;
                    this.status = status;
                    this.rawLine = rawLine;

}
}