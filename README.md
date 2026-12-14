# Parallel Cybersecurity Log Analyzer

A Java-based application developed to analyze cybersecurity login logs, identify suspicious activities, and compare the performance of serial and parallel processing.

The project combines cybersecurity techniques with Java multithreading and provides a graphical interface for analyzing log files and viewing results.

## 1. Project Overview

The Parallel Cybersecurity Log Analyzer processes login records to detect potentially suspicious activities, such as repeated failed login attempts and unusual login patterns.

It supports two processing approaches in the Java application:

- **Serial Processing:** Processes log records one at a time.
- **CPU Parallel Processing:** Uses multiple threads to process records concurrently.

The project also includes a separate CUDA C++ implementation to demonstrate GPU-based processing.

## 2. Main Features

- Reads and processes cybersecurity login log files.
- Validates input records and handles invalid data.
- Detects repeated failed login attempts and other suspicious activities.
- Supports serial and CPU parallel processing.
- Compares execution time across different processing modes.
- Displays analysis results through a JavaFX dashboard.
- Monitors folders for newly added log files.
- Generates alerts for suspicious activities.
- Provides charts and performance measurements.
- Exports analysis results as HTML incident reports.
- Includes a separate CUDA C++ implementation.

## 3. Technologies Used

- Java
- JavaFX
- Apache Maven
- Java Multithreading
- ExecutorService
- CUDA C++
- NVIDIA CUDA Toolkit
- Git and GitHub
- Google Colab for CUDA testing

## 4. Project Modules

The project is divided into the following modules:

**Module 1 – Log File Handling**

Reads login records from different file formats, validates the data, and handles file-related errors.

**Module 2 – Cybersecurity Detection**

Analyzes login activities and identifies suspicious behavior using detection rules.

**Module 3 – CPU Parallel Processing**

Uses Java multithreading to process log records concurrently.

**Module 4 – Performance Monitoring**

Measures and compares the execution time of serial and parallel processing.

**Module 5 – JavaFX Graphical User Interface**

Provides an interactive dashboard for selecting log files, running analysis, and viewing results.

**Additional Module – CUDA GPU Processing**

A separate CUDA C++ implementation demonstrates GPU-based processing. It was tested using Google Colab with an NVIDIA Tesla T4 GPU.

## 5. Additional Features

### Parallel Detection

The application includes separate serial and parallel detection engines. Both engines use the same detection rules, and automated tests check that they produce matching results.

### Performance Benchmarking

The benchmark feature compares serial processing with different CPU thread counts, including 1, 2, 4, 8, and 16 threads.

It measures execution time, speedup, and processing efficiency using generated log datasets.

### Alert Management

Suspicious activities are displayed through alerts, tables, and notifications. Alert information can also be saved in a log file.

### Folder Monitoring

The application can monitor a selected folder and automatically analyze newly added `.csv`, `.txt`, and `.log` files.

### Anomaly Analysis

The system includes a local Isolation Forest implementation that examines activity patterns across source IP addresses. It requires at least eight distinct source IP addresses to build a useful comparison baseline. Smaller datasets can still be analyzed using the existing detection rules.

### IP Risk Scoring

Each source IP address receives a risk score based on the detection rules triggered by its activity.

### Reports and Charts

The dashboard provides charts for suspicious activities, failed login attempts, and processing performance. Analysis reports can be exported as HTML files.

### Log File Formats

The application supports:
- CSV files
- TXT files
- Linux authentication logs (`auth.log`)

## 6. System Requirements

- Java JDK 25 or a compatible version
- Apache Maven
- JavaFX dependencies configured through Maven
- NVIDIA CUDA Toolkit (only for the separate CUDA implementation)

## 7. How to Run the Project

**Step 1 – Clone the repository**

```bash
git clone https://github.com/AneeqaK/Parallel-Cybersecurity-Log-Analyzer.git
```

**Step 2 – Open the project directory**

```bash
cd Parallel-Cybersecurity-Log-Analyzer
```

**Step 3 – Compile the project**

```bash
mvn clean compile
```

**Step 4 – Run the tests**

```bash
mvn test
```

**Step 5 – Launch the application**

```bash
mvn javafx:run
```

## 8. Sample Log Files

The project includes sample files in the `test-data/` directory.

- `suspicious-demo.csv` – Contains login activities that trigger the main detection rules.
- `auth-sample.log` – Contains SSH authentication records for testing.

A larger log file can be generated using:

```bash
java -cp target/classes com.cybersecurity.tools.LogGenerator test-data/huge-logs.csv 500000
```

## 9. CUDA Implementation

The CUDA component is maintained separately from the JavaFX application. It demonstrates GPU-based processing of login records using CUDA C++.

It was tested independently in Google Colab using an NVIDIA Tesla T4 GPU.

**Note:** CUDA processing is not currently available as an option in the JavaFX dashboard. The application currently supports serial and CPU parallel processing.

## 10. Testing

The project was compiled and tested using Maven.

The Java application was launched successfully, and its main features were checked using sample login data.

Automated tests cover important components, including log processing, detection, parallel processing, performance benchmarking, and report generation.

The CUDA implementation was tested separately in Google Colab.

## 11. Future Improvements

- Connect CUDA processing with the Java application.
- Improve suspicious activity detection.
- Support additional log formats.
- Test the system with larger datasets.
- Add more performance analysis features.
- Improve the dashboard and result visualization.

## 12. Project Status

The Java application currently provides log analysis through serial and CPU parallel processing. It includes a JavaFX dashboard, detection features, performance monitoring, and report generation.

The CUDA C++ implementation is maintained separately as an additional demonstration of GPU-based processing.

The project brings together cybersecurity log analysis, data processing, and parallel computing in one application.

---

**Repository:** [Parallel Cybersecurity Log Analyzer](https://github.com/AneeqaK/Parallel-Cybersecurity-Log-Analyzer)