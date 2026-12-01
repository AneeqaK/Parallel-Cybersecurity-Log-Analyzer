
package com.cybersecurity.loganalyzer.model;

import java.util.ArrayList;
import java.util.List;

public class LogReadResult {

    private List<LogEntry> validRecords;
    private List<String> rejectedRows;
    private List<String> errors;

    public LogReadResult() {
        this.validRecords = new ArrayList<>();
        this.rejectedRows = new ArrayList<>();
        this.errors = new ArrayList<>();
    }

    public void addValidRecord(LogEntry entry) {
        validRecords.add(entry);
    }

    public void addRejectedRow(String row) {
        rejectedRows.add(row);
    }

    public void addError(String error) {
        errors.add(error);
    }

    public List<LogEntry> getValidRecords() {
        return new ArrayList<>(validRecords);
    }

    public List<String> getRejectedRows() {
        return new ArrayList<>(rejectedRows);
    }

    public List<String> getErrors() {
        return new ArrayList<>(errors);
    }

    public int getTotalValidRecords() {
        return validRecords.size();
    }

    public int getTotalRejectedRecords() {
        return rejectedRows.size();
    }

    public int getTotalErrors() {
        return errors.size();
    }

    public int getTotalRecords() {
        return validRecords.size() + rejectedRows.size();
    }

    @Override
    public String toString() {
        return "LogReadResult{" +
                "validRecords=" + validRecords.size() +
                ", rejectedRows=" + rejectedRows.size() +
                ", errors=" + errors.size() +
                '}';
    }
}
