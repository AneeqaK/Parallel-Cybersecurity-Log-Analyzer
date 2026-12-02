package com.cybersecurity.loganalyzer.model;

import java.util.List;

/**
 * Represents the result of log analysis.
 */
public class AnalysisResult {
    private String engineName;
    private int totalEntries;
    private int failedLogins;
    private int successfulLogins;
    private List<Alert> alerts;
    private List<String> suspiciousIps;
    private long processingTimeNanos;
    private String status;
    private String message;


    

}