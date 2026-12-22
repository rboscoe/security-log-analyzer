# Security review and operating limits

This local, single-user training application analyzes exported files on demand.
It has no authentication, tenant isolation, encrypted storage, continuous collection
or tamper-evident audit trail. Keep it on a trusted computer. Run from the project
root so Streamlit loads the loopback binding and disabled usage statistics.
Do not expose it through a public tunnel or reverse proxy.

## Data handling

- The application reads uploaded bytes in memory. It stores normalized data,
  including messages, filenames and review notes, in unencrypted SQLite.
  Local settings can contain account names. Protect the project directory,
  backups, terminal output and downloaded reports with OS access controls.
- Git ignores data, imports, reports, exports and common log formats. Markdown
  reports elsewhere may still be tracked. Review staged files. Use synthetic
  examples only. Git exclusions cannot protect files already committed.
- No external lookup is needed for detection. Following a MITRE link opens
  an external website. The review checked configuration and application code,
  not all network traffic or third-party dependency behavior.
- Queries bind input values and use application-defined SQL fields. Imports
  and alert writes use transactions and foreign keys. A damaged database needs
  manual recovery from a trusted backup. Stop the app before copying it.
- CSV quotes fields and prefixes formula-like values with an apostrophe.
  Import columns as text. Spreadsheet readers and subsequent re-saving may
  reinterpret values. Markdown indents untrusted text. Review files privately
  before sharing. Neither export is a redaction or evidence preservation tool.

## Correctness and resource limits

Uploads are capped at 20 MiB and 100,000 parsed records per file. XML rejects
DTDs, nesting beyond 64 levels and records over 4,096 elements. Completed
records are released during parsing. Decoded text, data frames, detection inputs
and reports still consume memory. Total database size is uncapped. Large fields,
many alerts, broad searches and repeated evidence can increase memory and runtime.

Original record identity is not guaranteed. Overlapping inputs may merge distinct
events or leave duplicates. Confirm timezone and year before import. Missing host
data, account aliases, timestamp precision and incomplete exports affect rule
correlation. Review source logs before drawing conclusions. Status and notes
retain only the latest review. Simultaneous edits can overwrite each other.

## Milestone 11 verification

Run from the project root in PowerShell with the project environment installed.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe benchmark.py
```

Tests use temporary storage. The benchmark generates Windows CSV in memory
with 10 failures followed by 990 successes per account. It uses a fresh
temporary SQLite file for each size and checks repeat detection, SQLite
integrity and foreign keys. Times below are seconds from one Windows run.

| Records | Parse | Store | Detect and save | Repeat | Dashboard query | Keyword search | Alerts |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 0.137 | 0.146 | 0.079 | 0.044 | 0.011 | 0.024 | 30 |
| 100,000 | 1.324 | 2.445 | 0.453 | 0.473 | 0.087 | 0.219 | 300 |

The larger input was 4,790,040 bytes. Results exclude browser rendering
and file generation. Peak memory, concurrent sessions, high alert density,
large XML files and external spreadsheet behavior were not benchmarked.
Automated Streamlit tests exercise all six pages. These checks do not constitute
an independent security audit, vulnerability scan or browser compatibility test.
