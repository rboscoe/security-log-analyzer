# User guide

### Reports

Open **Reports** after saving alerts under **Security Alerts**. Combine inclusive
UTC trigger dates, severity, current status and rule. Enter an alert ID for one
investigation. Blank filters include all saved alerts. The preview shows up to
25 matches. Both downloads contain every match from the same snapshot.

- **CSV** includes one row per alert with review notes, supporting event IDs and
  applicable ATT&CK references. UTF-8 with a BOM supports Windows spreadsheet
  readers. Formula-like fields receive a leading apostrophe. Import columns as
  text to avoid automatic conversions. Keep the original export for reference.
- **Markdown** includes the filter scope, explanation, latest review, current
  ATT&CK guidance and chronological evidence summaries, including linked events
  outside the date range. Use Event Explorer for full stored messages.

With both synthetic scenarios imported and default detection run, filtering
to AUTH-003 should give one alert with eleven events. Download both files and
compare the alert ID, notes and UTC generation time. Reports are built in memory
and downloaded through your browser. Keep them outside Git and review sensitive
fields before sharing. Reload the page for updates made in another session.

### Detection Rules

Select a rule, review its matching logic and possible false positives, and
save before switching rules. Enable or disable detection, set severity, and
adjust applicable thresholds, time windows or administrative lists. Enter one
name per line. Account exceptions apply globally. Keep at least one monitored
group. The rule page and alert details include [MITRE ATT&CK context](detection_rules.md#mitre-attck).
The app works offline. Opening an official reference uses your browser.

The first save writes all eight settings to Git-ignored `data/rules.local.json`.
Both CLI and Streamlit use this local copy until you confirm **Restore defaults**,
which removes it and reloads `config/detection_rules.json`. Existing alerts and
reviews remain unchanged. Run detection again to evaluate imported logs.
The CLI samples also use current settings. Use default settings to reproduce
the walkthrough counts.

### Overview Dashboard

Open **Overview Dashboard** from the sidebar. Leave both date fields blank for
all records, or set either or both inclusive UTC dates. Alerts use the triggering
event time. A later scan or review does not move an alert to a different day.
Statuses reflect the latest review, even for past dates. Open investigations
include New and In Progress. High severity includes all statuses.

Daily volume counts all imported events. Authentication outcomes count only
failed and successful logins, excluding separate invalid-user records.
The IP chart ranks up to ten known source addresses by event count. The
account chart ranks up to ten recorded usernames by failed login count across
hosts. Hover over charts for values. Recent alerts shows up to ten results.

The dashboard reads saved data on each visit. It does not run detection.
After following the review setup below on an empty database, expect 21 events,
15 failed logins, one successful login, eight alerts and five high-severity
alerts. Before reviews, all eight are open. Filtering to February 2, 2026
shows five events and four alerts.

### Review alerts in Streamlit

1. In Import Logs, upload `samples/synthetic_authentication.csv` and
   `samples/synthetic_admin.csv` separately as Windows CSV.
2. Choose **Security Alerts** and **Run detection**. With only these files and
   default rules, expect eight new alerts on the first run. Imports do not
   automatically trigger detection.
3. Filter by severity or status. Results show 25 alerts per page, newest event
   first. Select an alert ID to see its explanation and linked evidence.
   Choose an event ID and expand the source file and stored message.
4. Change New to In Progress during review. Use True Positive or False Positive
   to record your assessment. Closed is a separate status that replaces the
   previous one, so include the disposition in your notes before closing.
   Click **Save investigation** before switching alerts or filters.
5. Run detection again. Unchanged results should show zero new and eight
   already saved. Clear any status filter to see alerts that left that queue.

The app adds alerts and alert_events tables to the existing database on launch.
Each scan saves findings and evidence links in one transaction. An identical
rule ID and set of event IDs preserve the original finding, status and notes.
Changed evidence can produce a new alert. Older alerts remain available even
if a later scan no longer matches them. The local, unencrypted database keeps
only the latest review, without a revision history. Avoid sensitive notes.

### Read-only command line

After setup, run the synthetic demonstration or analyze previously imported logs.

```powershell
.\.venv\Scripts\python.exe -m analyzer.detections.engine --sample
.\.venv\Scripts\python.exe -m analyzer.detections.engine --admin-sample
.\.venv\Scripts\python.exe -m analyzer.detections.engine
```

The first two commands demonstrate authentication and administrative findings.
Only the last command reads SQLite. All print JSON without saving findings.

## Import Logs

1. Select the log format and check **Use synthetic sample** or upload a file
   up to 20 MiB. For local times, enter the UTC offset in minutes. For traditional
   Linux logs, supply the year as well.
2. Check the first ten valid events and review any rejected entries before
   choosing **Import valid events**. Only valid rows are saved. Files with
   no valid events cannot be imported.
3. Review the last 25 imports, newest first. On an empty database, importing
   the Windows CSV, Windows XML and Linux samples in order adds 2, 1 and 5 rows.
   The XML shares one login with the CSV. Restart Streamlit to verify persistence.

The unencrypted, Git-ignored `data/security.sqlite3` contains filenames, SHA-256
file fingerprints, counts and normalized events including message text. Each
import commits in one transaction. Identical bytes are skipped even after a
rename or a change to time settings. Check time settings before saving a partial
import. There is no undo or correction interface yet.

Across different files, matching normalized rows are counted by occurrence.
Two identical rows followed by a file containing three matching rows give three
stored events in total. Windows 4624/4625 rows with a host, account and IP
ignore message differences for matching. This heuristic can merge distinct
events with the same fields or miss duplicates with different details. The
first stored record retains its original import reference and message.

## Event Explorer

Choose **Event Explorer** in the sidebar. After importing the synthetic Windows
CSV, enter `demo.user` under Username and choose `failure` under Outcome.
Select the local event ID below the table to inspect the stored message,
import filename and normalized fields. The Windows event code is `source_event_id`.

- Filters combine with AND. Username matches either target or actor. Hostname,
  source IP and account names use exact matches. Enter IPs as stored.
- Keyword matches literal substrings across normalized fields, including the
  message. SQLite ignores ASCII case. Search can scan the full database.
- Expand the UTC range to set either date and its time. Both endpoints include
  the entire selected second. The date controls cover 1900 through 2100.
- Pages start newest first, breaking ties by descending local ID. Changing
  filters or page size returns to page one. Table header sorting affects only
  the current page. Clear filters restores the full result set.

Run from the repository root so Streamlit loads the loopback address and
disabled usage statistics from `.streamlit/config.toml`. Keep private logs and
reports outside the repository. Use only synthetic data for project examples.
