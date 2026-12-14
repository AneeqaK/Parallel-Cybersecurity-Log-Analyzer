# Project Workflow – what happens when you use the app

This page explains the whole project in plain language: what each part does, in what order, and where to find it in the code.

## 1. The big picture

```mermaid
flowchart TD
    A[1. You pick a log file<br/>.csv / .txt / .log] --> B[2. LogReader checks every line<br/>valid rows kept, bad rows counted]
    B --> C[3. Warm-up run<br/>so timing is fair]
    C --> D[4a. Serial engine<br/>one thread, timed]
    C --> E[4b. Parallel engine<br/>N threads, timed]
    D --> F[5. AnalysisResult<br/>list of Alerts]
    E --> F
    F --> G[6. RiskScorer<br/>score 0-100 per IP]
    F --> H[7. Local AI<br/>Isolation Forest + optional Ollama]
    G --> I[8. Dashboard<br/>cards, charts, tables, popup]
    H --> I
    F --> J[AlertLogger<br/>reports/alerts.log]
    I --> L[Export Report<br/>HTML file]
```

## 2. Step by step

| # | Step | What it does | Code |
|---|------|--------------|------|
| 1 | **Choose file** | *Browse Log File* selects the log. *Engine* (Parallel/Serial) and *Threads* choose which result is shown. | `MainApp.buildDashboard` |
| 2 | **Read and validate** | Each line becomes a `LogEntry` (time, IP, user, success/fail). Malformed lines are rejected and counted, not crashed on. Linux SSH logs are handled by `AuthLogReader`. | `LogReader`, `AuthLogReader` |
| 3 | **Warm-up** | Small/medium files run both engines once, untimed, so Java's JIT compilation does not make the first engine look slower. | `MainApp.runAnalysis` |
| 4 | **Detect** | The same five rules run twice: once serially, once in parallel. Both are timed, so the dashboard shows Serial time, Parallel time and Speedup. Results are identical. | `DetectionEngine`, `ParallelDetectionEngine` |
| 5 | **Alerts** | Every rule hit becomes an `Alert` (severity, rule, IP, user, event count, description). | `AnalysisResult`, `Alert` |
| 6 | **Risk score** | Each distinct rule that fired for an IP adds a weight once (capped at 100) → LOW / MEDIUM / HIGH / CRITICAL. | `RiskScorer` |
| 7 | **Local AI** | An Isolation Forest finds IPs that behave unlike the others (needs 8+ distinct IPs). If Ollama is running, a local model also writes a plain-English explanation. No cloud key needed. | `ai/` package |
| 8 | **Show results** | Summary cards, "Alerts by Rule" chart, "Failed Logins Over Time" chart, IP Risk ranking, suspicious records (searchable), and a popup if alerts exist. | `MainApp.applyScan` |
| 9 | **Save / notify** | Alerts are appended to `reports/alerts.log`; *Export Report* writes an HTML report. | `AlertLogger`, `HtmlReportWriter` |

Heavy work (steps 2-7) runs on a background `Task`, so the window never freezes; only step 8 touches the screen.

## 3. The detection rules

| Rule | Default trigger | Meaning |
|---|---|---|
| ACCOUNT_FAILURES | 5 failures in 10 min on one account | password guessing on one user |
| IP_FAILURES | 10 failures in 10 min from one IP | brute force from one source |
| MULTIPLE_USERNAMES | 5 usernames in 15 min from one IP | username spraying |
| RAPID_ATTEMPTS | 8 attempts in 1 min from one IP | automated tool |
| SUCCESS_AFTER_FAILURES | success after 3 failures in 10 min | possible break-in (weight 40, the highest) |
| OFF_HOURS_LOGIN | success 00:00-05:00 (optional) | unusual time |

Thresholds can be changed in the **Settings** tab.

## 4. Why parallel works here

Every rule looks at one IP or one account at a time, so the data is split into independent groups. Groups are shared across a fixed thread pool (largest first, to balance load), each thread keeps its own alert list (no locks), and the lists are merged at the end. Grouping and merging are sequential, which limits speedup (Amdahl's law). Small files may run *slower* in parallel because thread start-up costs more than the work; the Benchmark tab shows where parallel starts to pay off.

## 5. The four tabs

- **Dashboard** – run an analysis, see cards, charts, IP risk and suspicious records. *Watch Folder...* auto-analyses any new file dropped in a folder.
- **Alerts & AI** – full alert table and the AI risk assessment.
- **Benchmark** – generates 10k-500k synthetic log lines and compares serial vs 1/2/4/8/16 threads (1 warm-up + 3 timed runs, median).
- **Settings** – thresholds, off-hours option, integrations.

## 6. Window behaviour

- Opens at ~85% of the usable screen (max 1240 x 800), centred, minimum 900 x 600, so the title bar is never cut off on small screens.
- Uses the normal title-bar buttons: minimize (temporary), maximize/restore, close. Double-click the header to maximize/restore.
- Close (the window's X) asks **Exit** (permanent) / **Minimize** (temporary) / **Cancel**. Exit stops the folder watcher first.

## 7. Package map

```
com.cybersecurity
├── gui/MainApp            JavaFX window (all tabs, window controls)
├── loganalyzer/
│   ├── logprocessing/     LogReader, AuthLogReader
│   ├── engine/            DetectionEngine, ParallelDetectionEngine, RiskScorer
│   ├── config/            DetectionConfig (thresholds)
│   └── model/             LogEntry, Alert, AnalysisResult
├── ai/                    Isolation Forest + optional Ollama
├── alerts/                AlertLogger, FolderWatcher
├── benchmark/             SyntheticLogGenerator, BenchmarkRunner
├── report/                HtmlReportWriter
└── cuda/                  separate CUDA C++ experiment (not wired into the GUI)
```
