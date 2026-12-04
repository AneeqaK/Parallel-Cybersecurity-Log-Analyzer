# Parallel-Cybersecurity-Log-Analyzer
A Java-based multithreaded cybersecurity log analyzer that detects suspicious login activities and compares serial and parallel execution performance.
## Module 1: Log Processing and Data Preparation

### Overview
Module 1 focuses on reading, processing, validating, and preparing cybersecurity log files for further analysis.

### Implemented Features
- Read log files using Java.
- Support CSV and TXT file formats.
- Validate CSV headers and required fields.
- Parse timestamps, source IP addresses, usernames, and login statuses.
- Validate IPv4 addresses and timestamps.
- Normalize login statuses into uppercase.
- Identify missing or invalid fields.
- Handle missing files, empty files, unsupported formats, and header-only files.
- Separate valid records, rejected rows, and parsing errors.

### Input File Format

The supported log file format contains four columns:

| Field         | Description |
|---|---|
| timestamp | Date and time of login |
| sourceIp | Source IPv4 address |
| username | Account username |
| status | SUCCESS or FAILED |

### Sample Datasets
The `test-data` directory contains synthetic datasets of different sizes:

- `small-logs.csv` — 10 records
- `medium-logs.csv` — 100 records
- `large-logs.csv` — 1000 records

### Main Java Classes
- `LogEntry.java` — Represents an individual log record.
- `LogReadResult.java` — Stores valid records, rejected rows, and errors.
- `LogReader.java` — Reads, parses, and validates log files.

### Compilation and Testing

Compile the project using:

```powershell
javac -encoding UTF-8 -d out src/main/java/com/cybersecurity/loganalyzer/model/LogEntry.java src/main/java/com/cybersecurity/loganalyzer/model/LogReadResult.java src/main/java/com/cybersecurity/loganalyzer/logprocessing/LogReader.java src/test/java/com/cybersecurity/loganalyzer/LogReaderTest.java
```

Run the test class:

```powershell
java -cp out com.cybersecurity.loganalyzer.LogReaderTest
```

### Expected Output
The log reader returns a structured result containing valid records, rejected rows, and parsing errors for further cybersecurity log analysis.