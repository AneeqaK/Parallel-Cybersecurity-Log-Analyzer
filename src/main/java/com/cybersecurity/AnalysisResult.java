package com.cybersecurity;
public class AnalysisResult {
    private int totalLogs;
    private int suspiciousLogs;
    private long processingTime;
    private java.util.Set<com.cybersecurity.loganalyzer.model.LogEntry> suspiciousRecords;
    public AnalysisResult(
            int totalLogs,
            int suspiciousLogs,
            long processingTime)
    {
      this.totalLogs = totalLogs;
      this.suspiciousLogs = suspiciousLogs;
      this.processingTime = processingTime;
    }
    public int getTotalLogs()
{
    return totalLogs;
}
public int getSuspiciousLogs()
    {
        return suspiciousLogs;
    }
public long getProcessingTime()
{
    return processingTime;
}

}