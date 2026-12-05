# Parallel-Cybersecurity-Log-Analyzer
A Java-based multithreaded cybersecurity log analyzer that detects suspicious login activities and compares serial and parallel execution performance.


## Project Overview

The Parallel Cybersecurity Log Analyzer processes login event records to identify potentially suspicious activities.

This project uses Java and Maven and is organized into modules to support log processing, cybersecurity detection, and performance analysis.

## Module 02: Cybersecurity Detection Engine

Module 02 focuses on analyzing login events and generating security alerts based on configurable detection rules.

### Main Objectives

- Analyze login events.
- Identify repeated failed login attempts.
- Detect suspicious activity from source IP addresses.
- Generate structured security alerts.
- Maintain a list of suspicious IP addresses.
- Measure analysis processing time.
- Validate input data and configuration settings.

## Detection Rules

The Detection Engine implements five detection rules:

1. **Repeated Account Failures:** Detects repeated failed login attempts against the same account within a configured time window.

2. **Repeated IP Failures:** Identifies source IP addresses generating multiple failed login attempts.

3. **Multiple Usernames:** Detects an IP address attempting to access multiple usernames.

4. **Rapid Login Attempts:** Identifies unusually frequent login attempts within a configured time window.

5. **Success After Repeated Failures:** Detects a successful login after repeated failed attempts for the same account and source IP.

## Technologies Used

- Java 21
- Apache Maven
- JUnit 5
- Git
- GitHub
- Visual Studio Code

## Project Structure

```text
src
├── main
│   └── java
│       └── com
│           └── cybersecurity
│               └── loganalyzer
│                   ├── config
│                   │   └── DetectionConfig.java
│                   ├── engine
│                   │   └── DetectionEngine.java
│                   └── model
│                       ├── LogEntry.java
│                       ├── Alert.java
│                       └── AnalysisResult.java
│
└── test
    └── java
        └── com
            └── cybersecurity
                └── loganalyzer
                    ├── config
                    │   └── DetectionConfigTest.java
                    ├── engine
                    │   └── DetectionEngineTest.java
                    └── model
                        ├── LogEntryTest.java
                        ├── AlertTest.java
                        └── AnalysisResultTest.java
```

## Configuration

Detection thresholds and time windows are managed through `DetectionConfig.java`.

The default configuration includes:

| Detection Rule | Threshold | Time Window |
|---|---:|---:|
| Account Failures | 5 | 10 minutes |
| IP Failures | 10 | 10 minutes |
| Multiple Usernames | 5 | 15 minutes |
| Rapid Attempts | 8 | 1 minute |
| Success After Failures | 3 | 10 minutes |

These values can be customized through the configuration class.

## Build Instructions

Make sure Java 21 and Maven are installed.

Clone the repository:

```bash
git clone https://github.com/AneeqaK/Parallel-Cybersecurity-Log-Analyzer.git
```

Navigate to the project directory:

```bash
cd Parallel-Cybersecurity-Log-Analyzer
```

Compile the project:

```bash
mvn clean compile
```

## Running Tests

Execute all unit tests:

```bash
mvn clean test
```

Build the project:

```bash
mvn clean package
```

## Testing Coverage

The project includes unit tests for:

- Login event validation.
- Security alert validation.
- Analysis result validation.
- Detection configuration validation.
- All five detection rules.
- Suspicious IP reporting.
- Duplicate suspicious IP prevention.
- Empty and mixed login event lists.
- Invalid input handling.

## Module 02 Contribution

Module 02 covers the Cybersecurity Detection Engine, its configurable detection rules, structured security alerts, suspicious IP reporting, and unit testing.

## Future Improvements

- Integration with real log sources.
- Additional cybersecurity detection rules.
- Enhanced reporting and visualization.
- Integration with parallel log processing.
- Performance comparison between serial and parallel execution.


