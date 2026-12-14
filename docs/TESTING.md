# Testing

Run everything: `mvn test`

During development the suite (123-124 JUnit 5 tests) was also run directly with the JUnit console launcher and passed.

| Area | What is verified |
|---|---|
| Existing log reader / detection engine / model tests | unchanged behaviour of the original rules |
| Parallel = serial | identical alerts, counts and suspicious IPs for 1, 2, 3, 4, 8, 16 buckets; also with the off-hours rule on; also 8 buckets on 1 worker |
| Duplicate suppression | no alert raised twice; unique suspicious IPs |
| Off-hours rule | disabled by default; flags 00:00-05:00 logins when enabled; range validation |
| RiskScorer | most dangerous IP ranked first; score capped at 100; level thresholds |
| AuthLogReader | Failed/Accepted/invalid-user lines parsed; unrelated or malformed lines and invalid IPs ignored |
| AI service | local fallback, Isolation Forest minimum-data handling, prompt sanitization (no raw log lines), Ollama response parsing, unknown risk values |
| FolderWatcher | new file reported exactly once |
| HtmlReportWriter | `<script>` in a username is escaped |
| BenchmarkRunner | every thread count reported, results match serial, generator reproducible |

The Ollama integration requires a locally running Ollama service and a downloaded model; it has not been exercised against a live model in this environment.

## Reading benchmark numbers
- Speedup over serial has two sources: **partitioning** (grouping by IP/username improves cache locality even on one core) and **threading**. *Threading gain* isolates the second one.
- On a machine with N cores, threading gain should approach min(threads, N) for large inputs and fall for small ones (thread start-up and the sequential grouping step; Amdahl's law).
- Always benchmark on your own machine with other programs closed. Numbers from a loaded or single-core machine are not representative.
