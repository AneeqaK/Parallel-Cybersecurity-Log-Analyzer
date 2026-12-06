# Parallel Cybersecurity Log Analyzer

A Java-based cybersecurity log analysis system that processes login records, identifies suspicious activities, and demonstrates the performance differences between serial and CPU parallel processing.

The project combines cybersecurity detection techniques with Java multithreading, parallel processing, a JavaFX graphical user interface, and a separate CUDA C++ implementation.

## 1. Project Overview

The Parallel Cybersecurity Log Analyzer analyzes login log files to identify potentially suspicious activities, such as repeated failed login attempts.

The system demonstrates different processing approaches:

- **Serial Processing:** Processes log records sequentially.
- **CPU Parallel Processing:** Uses Java multithreading to process records concurrently.
- **CUDA GPU Processing:** A separate CUDA C++ implementation demonstrates GPU-based processing. It is not currently integrated into the JavaFX application.

The application also compares processing times to demonstrate performance differences.

## 2. Main Features

- Reads cybersecurity login log files.
- Validates and processes log records.
- Detects suspicious login activities.
- Identifies repeated failed login attempts.
- Supports serial and CPU parallel processing.
- Displays analysis results through a JavaFX dashboard.
- Compares processing time between execution modes.
- Includes a separate CUDA C++ implementation.

## 3. Technologies Used

- Java
- JavaFX
- Maven
- Multithreading and ExecutorService
- CUDA C++
- NVIDIA CUDA Toolkit
- Google Colab with NVIDIA Tesla T4 GPU
- Git and GitHub

## 4. Project Modules

### Module 1 – Log File Handling
Reads login records from input files and handles record validation and errors.

### Module 2 – Cybersecurity Detection Engine
Analyzes login activity and identifies suspicious behavior, including repeated failed login attempts.

### Module 3 – CPU Parallel Processing
Uses Java multithreading to process log records concurrently and improve processing performance.

### Module 4 – Performance Monitoring
Measures and compares execution time for serial and CPU parallel processing.

### Module 5 – JavaFX Graphical User Interface
Provides a graphical dashboard for selecting processing modes, running log analysis, and viewing results and performance information.

### CUDA Processing Module – Separate Implementation
A separate CUDA C++ implementation demonstrates GPU-based analysis of repeated failed login attempts using an NVIDIA GPU. It was tested separately using Google Colab with an NVIDIA Tesla T4 GPU.

**Note:** The CUDA implementation is not currently connected to the JavaFX application. The JavaFX application currently provides Serial and CPU Parallel processing options.

## 5. Requirements

- Java JDK 25 or compatible version
- Apache Maven
- JavaFX dependencies configured through Maven
- NVIDIA CUDA Toolkit (only for the separate CUDA implementation)

## 6. How to Run the Java Application

Clone the repository:

```bash
git clone https://github.com/AneeqaK/Parallel-Cybersecurity-Log-Analyzer.git
```

Open the project directory:

```bash
cd Parallel-Cybersecurity-Log-Analyzer
```

Compile and package the project:

```bash
mvn clean package
```

Run the JavaFX application:

```bash
mvn javafx:run
```

## 7. Processing Modes

### Serial Processing
Processes login records one by one.

### CPU Parallel Processing
Uses multiple CPU threads to process login records concurrently.

### CUDA GPU Processing
Implemented separately in CUDA C++. It is not currently available as an option in the JavaFX dashboard.

## 8. Testing

The Java application was compiled and packaged successfully using Maven.

The JavaFX application was launched successfully, and the Serial and CPU Parallel processing options were checked using sample cybersecurity login data.

The separate CUDA implementation was tested in Google Colab using an NVIDIA Tesla T4 GPU.

## 9. Team Contributions

The project is developed collaboratively, with team members responsible for different modules:

- Log file handling and validation.
- Cybersecurity detection engine.
- CPU parallel processing.
- Performance monitoring.
- JavaFX graphical user interface.
- Separate CUDA C++ GPU implementation.

## 10. Future Improvements

- Integrate CUDA GPU processing with the Java application.
- Improve detection rules and analysis accuracy.
- Support larger cybersecurity log datasets.
- Improve performance monitoring and visualization.
- Add more advanced suspicious activity detection techniques.

## 11. Project Status

The Java application supports Serial and CPU Parallel processing through its JavaFX graphical interface. The CUDA C++ implementation is maintained separately and is not yet integrated into the GUI.
