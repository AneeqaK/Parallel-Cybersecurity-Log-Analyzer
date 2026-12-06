# Parallel Cybersecurity Log Analyzer

A Java-based cybersecurity log analysis system that processes login records, identifies suspicious activities, and demonstrates the performance differences between serial and CPU parallel processing.

The project combines cybersecurity detection techniques with Java multithreading and a JavaFX graphical user interface.

## 1. Project Overview

The Parallel Cybersecurity Log Analyzer reads cybersecurity login logs and analyzes them to identify potentially suspicious activities.

The system includes:

- Log file reading and validation.
- Detection of suspicious login activities.
- Serial log analysis.
- CPU-based parallel processing.
- Workload division and result aggregation.
- Execution-time measurement.
- JavaFX graphical dashboard.
- Separate CUDA C++ implementation for GPU-based log analysis.
- CUDA testing using an NVIDIA Tesla T4 GPU through Google Colab.

## 2. Technologies Used

- Java 25
- JavaFX 25.0.1
- Maven
- ExecutorService
- Callable and Future
- Java Multithreading
- JUnit 5
- Git and GitHub
- NVIDIA CUDA C++
- Google Colab
- NVIDIA Tesla T4 GPU

## 3. Project Modules

### Module 1: Log Processing and Data Preparation

This module reads and prepares cybersecurity log files for analysis.

**Implemented features:**

- Reads CSV and TXT log files.
- Parses timestamps, source IP addresses, usernames, and login statuses.
- Validates log records and required fields.
- Validates IPv4 addresses and timestamps.
- Normalizes login statuses.
- Handles missing files, empty files, and invalid records.
- Separates valid records, rejected rows, and parsing errors.

**Input format:**

| Field | Description |
|---|---|
| timestamp | Login date and time |
| sourceIp | Source IPv4 address |
| username | Account username |
| status | SUCCESS or FAILED |

Example:

```csv
timestamp,sourceIp,username,status
2026-12-01T10:00:00,192.168.1.50,admin,FAILED
2026-12-01T10:01:00,192.168.1.50,admin,FAILED
2026-12-01T10:02:00,192.168.1.50,admin,FAILED
```

**Main classes:**

- `LogEntry.java`
- `LogReadResult.java`
- `LogReader.java`

### Module 2: Cybersecurity Detection Engine

The detection engine analyzes login records and identifies suspicious patterns using configurable thresholds and time windows.

**Detection rules and default thresholds:**

| Detection rule | Threshold |
|---|---|
| Repeated failed logins for one account | 5 failures within 10 minutes |
| Repeated failed logins from one IP | 10 failures within 10 minutes |
| Multiple usernames accessed from one IP | 5 usernames within 15 minutes |
| Rapid login attempts | 8 attempts within 1 minute |
| Successful login after repeated failures | 3 failures within 10 minutes |

The engine generates alerts containing information such as severity, source IP, username, description, and event count.

Alert severity levels include:

- LOW
- MEDIUM
- HIGH

**Main classes:**

- `DetectionEngine.java`
- `DetectionConfig.java`
- `Alert.java`
- `AnalysisResult.java`

### Module 3: Serial Processing

Serial processing analyzes log records sequentially.

Each record is processed through a single execution path before the next operation proceeds.

The serial analyzer provides a baseline for comparing processing performance.

### Module 4: CPU Parallel Processing

CPU parallel processing distributes log-analysis work across multiple threads.

**Concepts used:**

- ExecutorService
- Callable
- Future
- Thread Pool
- Chunk Division
- Result Aggregation

The system measures processing time to compare CPU parallel execution with serial execution.

### Module 5: JavaFX Graphical User Interface

The JavaFX module provides a graphical interface for interacting with the log analyzer.

The application is launched through:

```powershell
mvn javafx:run
```

The GUI provides access to the log analysis workflow and displays analysis information and performance results.

**Main class:**

`com.cybersecurity.gui.MainApp`

### CUDA Processing Module

The project includes a separate CUDA C++ implementation developed and tested using Google Colab with an NVIDIA Tesla T4 GPU.

**Implemented features:**
- CUDA C++ kernel for parallel log-record processing.
- GPU-based detection of repeated failed login attempts for the same IP address and username.
- Execution and testing on an NVIDIA Tesla T4 GPU.

**Integration note:** The CUDA implementation is a separate demonstration and is not connected to the JavaFX application. The JavaFX dashboard currently supports Serial and CPU Parallel processing. CUDA integration with the main Java application is a future improvement.

## 4. Performance Analysis

The project compares serial and CPU parallel processing using execution-time measurements.

The comparison helps demonstrate how dividing workloads across multiple threads can affect processing time.

Performance depends on factors such as:

- Number of log records.
- Number of available CPU cores.
- Number of worker threads.
- Task distribution and aggregation overhead.
- Hardware specifications.

Very small datasets may not demonstrate a reliable parallel speedup because thread-management overhead can outweigh the benefits.

## 5. Project Structure

```text
Parallel-Cybersecurity-Log-Analyzer/
│
├── src/
│   ├── main/
│   │   └── java/
│   │       └── com/cybersecurity/
│   │           ├── cuda/
│   │           ├── detection/
│   │           ├── gui/
│   │           ├── loganalyzer/
│   │           │   ├── config/
│   │           │   ├── engine/
│   │           │   ├── logprocessing/
│   │           │   └── model/
│   │           ├── parallel/
│   │           ├── serial/
│   │           ├── testing/
│   │           ├── AnalysisResult.java
│   │           └── Main.java
│   │
│   └── test/
│       └── java/
│
├── test-data/
├── pom.xml
└── README.md
```

## 6. Requirements

Install the following before running the application:

- Java Development Kit (JDK) 25
- Apache Maven
- Git (optional, for repository management)

Verify Java and Maven:

```powershell
java -version
mvn -version
```

## 7. How to Run the Project

Clone the repository:

```powershell
git clone https://github.com/AneeqaK/Parallel-Cybersecurity-Log-Analyzer.git
```

Open the project directory:

```powershell
cd Parallel-Cybersecurity-Log-Analyzer
```

Compile the project:

```powershell
mvn clean compile
```

Run the JavaFX application:

```powershell
mvn javafx:run
```

Run the Maven test phase:

```powershell
mvn test
```

## 8. Testing and Verification

The project includes test source files for log processing, dataset handling, and detection-related functionality.

Manual verification has also been performed using a sample dataset containing repeated failed login attempts.

The sample account-level detection scenario was checked using both serial and CPU parallel analysis.

Both modes identified the five suspicious records in that test scenario.

**Testing note:** The previous Maven test run completed successfully but reported zero tests discovered. Therefore, automated JUnit test coverage still needs verification.

## 9. Team Contributions

The project is divided into modules among five team members.

**Module 1 – Log Processing and Data Preparation**

- Log file reading.
- CSV and TXT processing.
- Data validation.
- Log parsing and error handling.

**Module 3 – Serial and Parallel Processing**

- Serial analyzer.
- CPU parallel analyzer.
- Callable and Future.
- Chunk division.
- Result aggregation.
- Separate CUDA C++ implementation and GPU testing using Google Colab.
- Performance comparison.

**Module 5 – JavaFX Graphical User Interface**

- JavaFX application window.
- GUI integration with analysis modules.
- Display of analysis results.
- Serial and CPU parallel analysis interaction.
- Performance information display.

Other team members contribute to their respective project modules.

## 10. Future Improvements

- Integration of the separate CUDA implementation with the main Java application.
- Real-time cybersecurity log monitoring.
- Support for additional log formats.
- More advanced threat-detection rules.
- Larger performance benchmark datasets.
- Expanded automated testing.
- Improved visualization and reporting.

## 11. Conclusion

The Parallel Cybersecurity Log Analyzer demonstrates how cybersecurity log analysis can be combined with parallel computing concepts.

It includes log processing, suspicious-login detection, serial analysis, CPU multithreading, performance measurement, and a JavaFX graphical interface.

The project provides a practical demonstration of Java parallel programming concepts applied to cybersecurity log analysis.
