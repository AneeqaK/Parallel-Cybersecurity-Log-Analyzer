
# Parallel Cybersecurity Log Analyzer

A Java-based multithreaded cybersecurity log analyzer that detects suspicious login activities and compares serial and parallel execution performance.

## Project Overview

This project analyzes cybersecurity logs using serial and parallel processing techniques. The system identifies suspicious login activities and demonstrates how parallel computing can improve workload handling.

The project is developed using Java and includes Thread Pool implementation, Callable, Future, Chunk Division, Result Aggregation, and CUDA simulation.

## Technologies Used

- Java
- ExecutorService
- Callable
- Future
- Java Multithreading
- CUDA simulation
- Git and GitHub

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

| Field | Description |
|---|---|
| timestamp | Date and time of login |
| sourceIp | Source IPv4 address |
| username | Account username |
| status | SUCCESS or FAILED |

### Sample Datasets

The `test-data` directory contains synthetic datasets:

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

## Serial Processing

Serial processing analyzes logs one by one.

Logs are processed sequentially using a single execution path.

## Parallel Processing

Parallel processing uses multiple threads.

Tasks are distributed among multiple threads for faster execution.

## Chunk Division

The workload is divided into four chunks.

## Future and Callable

Callable tasks return results through Future objects.

Future objects collect results returned by callable tasks.

## CUDA Module

CUDA processing simulates GPU-based execution.

The CUDA module demonstrates GPU-based processing simulation.

## Performance Analysis

Parallel execution improves workload handling compared with serial execution.

The project compares execution times of different processing approaches.

## Output Example

```text
Application Started

Total Suspicious Logs = 420

GPU Result = 500

Application Finished
```

## Testing

Serial, parallel, and CUDA simulation modules have been tested according to their respective implementations.

## Team Contributions

### Team Member 1: Log Processing and Data Preparation

- Log file reading
- CSV and TXT support
- Data validation
- Log parsing
- Error handling

### Team Member 3: Serial and Parallel Processing

- Serial Analyzer
- CPU Parallel Analyzer
- Callable and Future
- Chunk Division
- Result Aggregation
- CUDA simulation
- Performance Results

## Project Structure

The project includes the following modules:

- Serial Processing Module
- Parallel Processing Module
- CUDA Processing Module
- Log Processing Module
- Testing Module
- Performance Analysis Module

## Future Improvements

Possible improvements include:

- Real-time log analysis
- Large-scale datasets
- Advanced threat detection
- Real CUDA integration
- Improved performance monitoring

## Conclusion

The project demonstrates serial and parallel cybersecurity log analysis using Java.

It implements ExecutorService, Callable, Future, Chunk Division, Result Aggregation, and CUDA simulation to compare different processing approaches.
