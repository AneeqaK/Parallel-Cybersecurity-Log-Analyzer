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
}