# Parsing synthetic security logs

Run this PowerShell block from the repository root after following the README setup.

```powershell
@'
from datetime import timezone
from pathlib import Path
from analyzer.validation import parse_log

for path in sorted(Path("samples").glob("synthetic_*")):
    source = {".csv": "windows_csv", ".xml": "windows_xml", ".log": "linux_auth"}[path.suffix]
    result = parse_log(path.name, path.read_bytes(), source, year=2026, offset=timezone.utc)
    print(path.name, len(result.events), "accepted", len(result.errors), "rejected")
    print(result.events[["timestamp", "event_type", "username"]].to_string(index=False))
'@ | .\.venv\Scripts\python.exe -
```

Expect five Linux records, two per original Windows sample, 16 authentication
scenario records and five administrative scenario records with zero rejections.
The first Windows event appears in both files by design.

## Input contract

Use parse_log(filename, data, source, year=..., offset=...) with raw bytes.
The filename supplies an extension only. Use UTF-8 with optional BOM or UTF-16
with BOM. Files are limited to 20 MiB and 100,000 records including rejections.
Parsing is in memory. XML releases completed event trees during parsing.
XML depth is limited to 64 levels and each record to 4,096 elements.
These limits do not guarantee a fixed memory footprint.

- **windows_csv** accepts comma-separated .csv with case-insensitive headers.
  Include EventID, Event ID or Id and one of Timestamp, TimeCreated, Date and Time
  or SystemTime. Optional fields include Computer, TargetUserName, SubjectUserName,
  IpAddress, MemberName, MemberSid and Message or Description. English Event Viewer
  exports may have a blank final header after Task Category. For 4624 and 4625
  the parser can extract the account and source address from standard English
  message sections. Structured fields take precedence.
- **windows_xml** accepts .xml with one Event or an Events wrapper. It reads
  System/EventID, TimeCreated's SystemTime attribute, Computer, named EventData
  fields and RenderingInfo/Message. DTDs are forbidden. Native EVTX is unsupported.
- **linux_auth** accepts .log, .txt or extensionless files. Each nonblank line
  needs a timestamp, host, and service with optional numeric PID. Supported
  messages include sshd Accepted or Failed password/publickey, Invalid user,
  sudo USER and COMMAND entries, and useradd new user records. Invalid user
  is separate from the failed password line that can follow it. Commands remain text.

## Time and results

Use ISO timestamps with a time and explicit offset when possible. Windows also
accepts US month/day/year with seconds and 24-hour or AM/PM time. Traditional
Linux dates such as Jan 15 14:30:00 require an explicit year and English month
support. Supply datetime.timezone for timestamps without a zone. Split logs
across year or daylight saving boundaries when the missing context changes.
UTC output uses ISO strings with up to microsecond precision.

The events DataFrame includes timestamp, source_type, source_event_id, event_type,
hostname, username, actor_username, source_ip, outcome, target_group and message.
Missing optional fields are null. Windows IDs 4624, 4625, 4720, 4728, 4732,
4756, 4729, 4733, 4757, 4672 and 1102 receive specific classifications. Other valid IDs use other.
Group events separate the affected member from the actor and group. A login
outcome describes authentication only. Administrative events use unknown.

Inspect result.errors even when events is empty. Record numbers are one-based
logical entries excluding headers. Unsupported lines, bad dates, invalid IPs
and incorrect column counts are rejected individually. File problems such as
unsafe XML, missing CSV headers, invalid encoding or broken quoting raise
ValueError. No records are persisted or deduplicated. Treat messages as
untrusted and keep private logs out of console transcripts and Git.
