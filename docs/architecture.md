# Architecture

The Streamlit process serves a local browser. The command-line detector shares
the same Python modules and SQLite database. Neither path requires a separate
database server or a scheduled job.

```mermaid
flowchart TD
    Upload[Import Logs] --> Validate[Validate and parse]
    Validate --> Normalize[Normalize to UTC]
    Normalize --> Preview[Preview and confirm]
    Preview --> DB[(SQLite)]
    DB --> Explorer[Event Explorer]
    DB --> Engine[Detection engine]
    Rules[Detection Rules] --> Settings[Local JSON settings]
    Settings --> Engine
    Engine --> CLI[Read-only JSON output]
    Engine --> Save[Save new alerts and evidence]
    Save --> DB
    DB <--> Review[Security Alerts and reviews]
    DB --> Dashboard[Dashboard queries]
    DB --> Reports[CSV and Markdown downloads]
```

## Code map

| Path | Responsibility |
|---|---|
| `app.py`, `views/` | Navigation and six Streamlit pages |
| `analyzer/validation.py`, `parsers/` and `normalization.py` inside analyzer | Validate bytes, extract fields and build a common Pandas DataFrame |
| `analyzer/database.py` | Initialize tables, commit imports and run parameterized explorer queries |
| `analyzer/detections/` | Validate settings, group events, evaluate rules and provide ATT&CK guidance |
| `analyzer/alerts.py` | Deduplicate findings, link evidence and save reviews |
| `analyzer/dashboard.py` | Aggregate event and alert metrics from a consistent read transaction |
| `analyzer/reporting.py` | Select alerts and supporting events together, then serialize downloads |
| `tests/`, `benchmark.py` | Isolated regression tests and synthetic performance checks |

## Evidence model

```mermaid
erDiagram
    IMPORTS ||--o{ EVENTS : contains
    EVENTS ||--o{ ALERT_EVENTS : supports
    ALERTS ||--|{ ALERT_EVENTS : references
```

The database lives at `data/security.sqlite3`. An import records a SHA-256 file
digest and processing counts. Event fingerprints include an occurrence number
to retain repeated attempts. One event can support multiple rules. Each saved
alert uses a fingerprint of the rule ID and sorted evidence IDs. An unchanged
scan preserves review notes. Different evidence can generate another finding.
The link table uses a composite key so an event appears once per alert.

Trigger time determines report and dashboard dates. Detection time records when
the finding was saved. Review time records the latest assessment. There is no
status history. A scan commits its new findings and links together. Exporting
reads current reviews and resolves mappings from the current catalog.

## Configuration and trust boundaries

Only the application opens the SQLite file. Uploaded filenames are metadata.
The parser handles uploaded bytes in memory. The settings page saves an atomic
local override in `data/rules.local.json`. Restoring defaults removes this
override and reloads `config/detection_rules.json`. The CLI prints results
without inserting alerts. Keep the app on loopback and protect the data folder
and downloads. [Operating limits](security_limitations.md) cover known risks.
