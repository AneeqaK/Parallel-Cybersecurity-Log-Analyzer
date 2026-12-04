# Parallel-Cybersecurity-Log-Analyzer
A Java-based multithreaded cybersecurity log analyzer that detects suspicious login activities and compares serial and parallel execution performance.
Parallel-Cybersecurity-Log-Analyzer
A Java-based multithreaded cybersecurity log analyzer that detects suspicious login activities and compares serial and parallel execution performance.

Project Overview
This project analyzes cybersecurity logs using serial and parallel processing techniques. The system identifies suspicious login activities and demonstrates how parallel computing can improve workload handling.

The project was developed using Java and includes Thread Pool implementation, Callable, Future, Chunk Division, Result Aggregation and CUDA simulation.

Technologies Used
Java
ExecutorService
Callable
Future
CUDA
Java Multithreading
Git and GitHub
Features
Serial Log Analysis
Parallel Processing
Chunk Division
Result Aggregation
CUDA Integration
Execution Time Tracking
Performance Comparison
Serial Processing
Serial processing analyzes logs one by one.

Logs are processed sequentially using a single execution path.

Parallel Processing
Parallel processing uses multiple threads.

Tasks are distributed among multiple threads for faster execution.

CUDA Module
CUDA processing simulates GPU based execution.

The CUDA module demonstrates GPU based processing simulation.

Chunk Division
Workload is divided into four chunks.

The workload is divided equally among four chunks.

Future and Callable
Callable tasks return results through Future objects.

Future objects collect results returned by callable tasks.

Performance Analysis
Parallel execution improves workload handling compared with serial execution.

Output Example
Application Started

Total Suspicious Logs = 420

GPU Result = 500

Application Finished

Testing
Serial, Parallel and CUDA modules were tested successfully.

Team Member 3 Contribution
Serial Analyzer
CPU Parallel Analyzer
Callable and Future
Chunk Division
Result Aggregation
CUDA Module
Performance Results
Project Structure
Serial Processing Module
Parallel Processing Module
CUDA Processing Module
Testing Module
Performance Analysis Module
Benchmark Results
Serial Execution Completed
Parallel Execution Completed
CUDA Execution Completed
All Modules Working Successfully
Future Improvements
Future versions can integrate real GPU execution and large scale datasets.

Possible improvements:

Real-time log analysis
Large-scale datasets
Advanced threat detection
Real CUDA integration
Conclusion
The project successfully demonstrates serial and parallel cybersecurity log analysis.

It implements ExecutorService, Callable, Future, Chunk Division, Result Aggregation and CUDA simulation to compare different processing approaches.