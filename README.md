# Security Log Analyzer

Investigate Windows and Linux authentication and account activity on a local Windows PC.
This Python project follows a SOC analyst's workflow from raw logs to an evidence-backed
investigation report. It uses Streamlit, Pandas, SQLite and Plotly. No cloud account
or API key is needed.

**Try the case** · Ten failures precede a successful login in ten seconds. Which
events support the alert, and what would you need to confirm unauthorized access?
[Follow the investigation](docs/investigation_examples.md).

![Dashboard with 21 synthetic events, eight alerts and five high-severity findings](docs/screenshots/dashboard.png)

## Run on Windows

Use PowerShell in the repository root. The clean installation was tested with
Python 3.14.6. Install Python 3.14 first and check that `python --version` works.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m streamlit run app.py
```

If Windows opens the Store, use `py -3.14 -m venv .venv` or the full path to
your installed interpreter for the first command. For a Python installation
under LocalAppData, try `& "$env:LOCALAPPDATA\Python\bin\python.exe" -m venv .venv`.

Open [127.0.0.1:8501](http://127.0.0.1:8501) or the loopback URL printed by
Streamlit. Press Ctrl+C to stop. Start from the project root so Streamlit
loads the loopback and telemetry settings. Internet access is needed for
package installation. Analysis runs locally.

## Reproduce the dashboard

Start with an empty database and default rules. All demo data is synthetic.

1. Open **Import Logs**, choose Windows CSV and leave the built-in sample box
   unchecked. Upload [authentication activity](samples/synthetic_authentication.csv)
   and [administrative activity](samples/synthetic_admin.csv) separately. Preview
   each file and select **Import valid events**.
2. Open **Security Alerts** and click **Run detection**. Expect eight new alerts.
   Run it again to verify that all eight are recognized as existing.
3. Open **Overview Dashboard**. The 21 records include 15 failed and one successful
   login. Five of eight alerts are High. The remaining events concern administration.
4. Filter **Event Explorer** to `192.0.2.10`. Compare the eleven events with
   AUTH-003. Save an assessment under **Security Alerts**, then filter **Reports**
   by alert ID and download CSV or Markdown.

## How it works

Source-specific parsers normalize timestamps to UTC and distinguish the acting
account from the target. SQLite links saved alerts to the events that triggered
them. Manual scans apply rolling time windows, distinct-account counts and
administrative rules. Each finding carries a reason and the supporting IDs.

| Rule family | What to look for |
|---|---|
| AUTH-001 through AUTH-004 | Repeated failures, concentrated retries, success after failures and possible spraying |
| ACCT-001 | Account creation outside configured exceptions |
| PRIV-001 and PRIV-002 | Monitored group changes and privileged activity soon after creation |
| AUDIT-001 | Windows security log clearing |

Use **Detection Rules** to adjust thresholds, severity and exceptions.
[Rule definitions and MITRE ATT&CK references](docs/detection_rules.md) explain
where each mapping applies and how legitimate activity can trigger a finding.

## Application tour

| Import and validate | Search events |
|---|---|
| [![Import preview](docs/screenshots/import.png)](docs/screenshots/import.png) | [![Event Explorer](docs/screenshots/events.png)](docs/screenshots/events.png) |
| **Investigate alerts** | **Tune rules** |
| [![Alert queue](docs/screenshots/alerts.png)](docs/screenshots/alerts.png) | [![Rule configuration](docs/screenshots/rules.png)](docs/screenshots/rules.png) |

[View the Reports screen](docs/screenshots/reports.png) · [User guide](docs/usage.md) ·
[Architecture](docs/architecture.md) · [Supported formats](docs/supported_log_formats.md)

## Verify the project

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe benchmark.py
```

The Windows verification run passed **122 tests**. The benchmark uses temporary
databases. In one 100,000-event run, parsing took 1.324 seconds, storage 2.445
seconds and detection with alert storage 0.453 seconds. See the
[benchmark method and limitations](docs/security_limitations.md) before comparing results.

## Scope and privacy

Designed for single-user historical analysis. It does not collect live events.
Supported inputs are documented Windows CSV and XML exports and selected Linux
authentication messages. Native EVTX is unsupported. Imports are limited to
20 MiB and 100,000 records per file. Fixed offsets and missing log fields can
affect correlation. Validate findings against original records.

The local database, settings and downloaded reports are unencrypted. Use synthetic
data for demonstrations and keep private records outside Git. See
[security and operating limits](docs/security_limitations.md) for storage,
deduplication, export and review caveats.

## License

Released under the [MIT License](LICENSE).
