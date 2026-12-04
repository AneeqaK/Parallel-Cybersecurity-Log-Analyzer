# Parallel-Cybersecurity-Log-Analyzer
A Java-based multithreaded cybersecurity log analyzer that detects suspicious login activities and compares serial and parallel execution performance.
Project Overview
The system is designed to identify suspicious login activities from cybersecurity logs.
This project analyzes cybersecurity logs using serial and parallel processing.
Technologies Used
Java Multithreading
Java
Git and GitHub
ExecutorService
Callable
Future
CUDA
Features
Execution Time Tracking
Serial Log Analysis
Parallel Processing
Chunk Division
Result Aggregation
CUDA Integration
Performance Comparison
Serial Processing
Logs are processed sequentially using a single execution path.
Serial processing analyzes logs one by one.
Parallel Processing
Tasks are distributed among multiple threads for faster execution.
Parallel processing uses multiple threads.
CUDA Module
The CUDA module demonstrates GPU based processing simulation.
CUDA processing simulates GPU based execution.
Chunk Division
The workload is divided equally among four chunks.
Workload is divided into four chunks.
Future and Callable
Future objects collect results returned by callable tasks.
Callable tasks return results through Future objects.
Output Example
Application Started
Performance Analysis
Parallel execution improves workload handling compared with serial execution.
Total Suspicious Logs = 420
GPU Result = 500
Application Finished
Testing
Serial, Parallel and CUDA modules were tested successfully.
Team Member 3 Contribution
Serial Analyzer
CPU Parallel Analyzer
Callable and Future
CUDA Module
Performance Results
Conclusion
The project successfully demonstrates serial and parallel cybersecurity log analysis.
Future Improvements