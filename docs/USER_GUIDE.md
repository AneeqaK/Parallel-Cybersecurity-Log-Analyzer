# User guide

## Run
    mvn clean compile
    mvn javafx:run
(Run these in the folder that contains `pom.xml`.)

## Dashboard tab
1. **Browse Log File** and pick a `.csv`, `.txt` or `.log` file.
2. Choose the **Engine** (Parallel or Serial) and **Threads**, then **Start Analysis**.
   Both engines are always timed so the cards show serial time, parallel time and speedup.
3. Read the summary cards, the *Alerts by Rule* and *Failed Logins Over Time* charts, the *IP Risk Ranking* and the suspicious records (searchable).
4. **Export Report** saves an HTML incident report (open in a browser, Print > Save as PDF).
5. **Watch Folder...** analyses every new log file that appears in a folder and raises alerts automatically.

## Alerts & AI tab
- Banner and table of all alerts; a popup appears when suspicious activity is found; alerts are also written to `reports/alerts.log`.
- *AI Risk Assessment* shows risk level, findings and recommended actions. Local Isolation Forest analysis runs for every scan. If Ollama is running, the app also asks the local model for explanations; otherwise it shows the local rules/ML assessment.

## Benchmark tab
Pick a size and **Run Benchmark**. Columns: time, speedup vs serial, efficiency (speedup / threads), **threading gain** (k threads vs the same partitioning on one worker) and whether results match serial. Close other programs while it runs.

## Settings tab
Edit the detection thresholds and the optional off-hours rule. Changes apply to the next run.

## Input formats
- CSV/TXT with header `timestamp,sourceIp,username,status` (status SUCCESS or FAILED).
- Linux `auth.log`: lines like `Failed password for invalid user admin from 1.2.3.4 ...` and `Accepted password for bob from ...`.

## Troubleshooting
- *No POM in this directory*: `cd` into the folder that contains `pom.xml`.
- *Local AI*: Ollama must be running at `http://localhost:11434`. The default model is `llama3.2:3b`; use `OLLAMA_HOST` or `OLLAMA_MODEL` only if you use a different local setup.
- *Parallel slower than serial*: normal for small files; thread start-up costs more than the work.

## Window controls

The window opens at about 85% of your screen and is centred. Use the title-bar buttons: minimize (hide temporarily to the taskbar), maximize / restore, and close. Closing asks: **Exit** quits permanently, **Minimize** hides it temporarily, **Cancel** keeps working. Double-click the header to maximize or restore.
