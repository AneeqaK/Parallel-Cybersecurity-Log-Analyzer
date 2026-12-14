# Architecture

```mermaid
flowchart LR
    F[Log file<br/>.csv .txt .log] --> R[LogReader / AuthLogReader]
    W[FolderWatcher] -->|new file| R
    R --> E[(List of LogEntry)]
    E --> S[DetectionEngine<br/>serial]
    E --> P[ParallelDetectionEngine<br/>partition + thread pool]
    S --> A[AnalysisResult + Alerts]
    P --> A
    A --> K[RiskScorer<br/>per-IP score]
    A --> UI[JavaFX dashboard<br/>cards, charts, tables, popup]
    A --> L[AlertLogger<br/>reports/alerts.log]
    A --> AI[AiAnalysisService<br/>local Ollama model or offline rules]
    AI --> UI
    A --> X[HtmlReportWriter]
    B[BenchmarkRunner<br/>SyntheticLogGenerator] --> S
    B --> P
```

## Packages

| Package | Responsibility |
|---|---|
| `loganalyzer.logprocessing` | Read and validate CSV/TXT logs; `AuthLogReader` parses Linux SSH logs |
| `loganalyzer.engine` | Rule-based `DetectionEngine`, `ParallelDetectionEngine`, `RiskScorer` |
| `loganalyzer.config` | `DetectionConfig` thresholds and windows |
| `ai` | `AiAnalysisService`, `AiConfig`, `AiInsight`, `MiniJson` (no extra dependencies) |
| `alerts` | `AlertLogger`, `FolderWatcher` |
| `benchmark` | `SyntheticLogGenerator`, `BenchmarkRunner`, `BenchmarkPoint` |
| `report` | `HtmlReportWriter` (HTML-escapes all log-derived values) |
| `gui` | `MainApp` and `resources/styles/theme.css` |

## Detection rules

| Rule | Default | Groups by |
|---|---|---|
| ACCOUNT_FAILURES | 5 failures / 10 min on one account | username |
| IP_FAILURES | 10 failures / 10 min from one IP | IP |
| MULTIPLE_USERNAMES | 5 usernames / 15 min from one IP | IP |
| RAPID_ATTEMPTS | 8 attempts / 1 min from one IP | IP |
| SUCCESS_AFTER_FAILURES | success after 3 failures / 10 min | username |
| OFF_HOURS_LOGIN (optional) | success between 00:00 and 05:00 | username |

## How the parallel engine works

Every rule looks at one IP or one account at a time, so the data can be split into independent partitions. Entries are grouped by IP and by username, groups are assigned greedily (largest first) to the least-loaded bucket, and each bucket is analysed by a task in a fixed thread pool. Each task has its own alert list, so no locks are needed. Grouping and merging are sequential, which limits speedup (Amdahl's law). Results are identical to the serial engine; tests verify this for 1 to 16 buckets.

## Security design

- Log fields are attacker-controlled. Before reaching the AI they are sanitized, length-limited and marked as untrusted data in the prompt; the AI output is only displayed.
- HTML reports escape every log-derived value; the alert log strips newlines to prevent forged log lines.
- Ollama host/model can be configured through environment variables; no cloud AI API key is required.
- With AI enabled only an alert summary is sent, never the raw log file.
