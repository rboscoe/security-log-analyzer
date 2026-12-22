# Detection rules

Run from the project root in PowerShell. The sample command reads the synthetic
CSV in memory and assigns one-based record numbers. The second command opens
the local database read-only and uses the IDs shown in Event Explorer.

```powershell
.\.venv\Scripts\python.exe -m analyzer.detections.engine --sample
.\.venv\Scripts\python.exe -m analyzer.detections.engine
```

The JSON array contains investigation leads. An empty array means no rule
matched. Output can contain account names and IP addresses. Keep it private.
These commands do not save findings. The Security Alerts page persists
findings when you click Run detection.

## Authentication

| Rule | Default trigger | Severity | Possible benign explanation |
|---|---|---|---|
| AUTH-001 | 5 failures for one account across any IP in 5 minutes | Medium | Typing errors or stale credentials |
| AUTH-002 | 10 failures for one account from one IP in 5 minutes | High | A client retrying an old password |
| AUTH-003 | Success after at least 5 failures for the same account and IP in 10 minutes | High | A user remembering their password |
| AUTH-004 | Failures against 5 distinct accounts from one IP in 10 minutes | High | Shared proxy or authentication gateway |

Use Detection Rules to edit thresholds and minutes, save and rerun. Both
are positive integers up to 1,000,000. For AUTH-004 threshold counts distinct
accounts. For AUTH-003 it counts failures before success. Defaults are demo
settings. Compare with normal traffic before drawing conclusions.

## Correlation and evidence

- Each rule separates operating system and destination hostname. Missing hosts
  share one unknown group per OS. Windows accounts and hostnames ignore case.
  Linux accounts preserve case. Missing and placeholder (-) usernames are
  skipped. AUTH-002 through AUTH-004 require a source IP.
- Only failed_login and successful_login participate. Separate invalid_user
  messages are excluded to avoid counting the same SSH attempt twice.
- Events are sorted by UTC time. Windows include the exact lower boundary.
  AUTH-003 requires strictly earlier failures and resets on each success.
  The other rules count failures even if a success intervenes.
- Failure rules report the first crossing and rearm when the count in the
  rolling window falls below threshold. Evidence covers the triggering window,
  not later attempts. Rules can overlap. Every invocation recomputes findings.
- With defaults, synthetic_authentication.csv yields AUTH-001 on records 1–5,
  AUTH-002 on 1–10, AUTH-003 on 1–11 and AUTH-004 on 12–16.

## Investigation limits

Use the event IDs to compare times, hosts, account names, IPs and messages.
Check for expected shared infrastructure, password changes and authorized
activity. A successful login alone cannot establish who used the account.
Failures across accounts do not reveal whether one password was reused.
These rules can miss slow, distributed or cross-host activity. Missing fields,
clock errors, account aliases and import deduplication can affect counts.
Analysis loads relevant records into memory. Large datasets have not
been benchmarked.

## Account and privilege rules

Run `.\.venv\Scripts\python.exe -m analyzer.detections.engine --admin-sample`
for the separate synthetic_admin.csv scenario. To investigate in Event Explorer,
upload it as Windows CSV and run the command without flags. Database IDs vary.

| Rule | Default condition | Severity | Sample evidence | Benign explanation |
|---|---|---|---|---|
| ACCT-001 | Named Windows 4720 or Linux useradd outside configured exceptions | Medium | 1 | Routine onboarding |
| PRIV-001 | Member added to or removed from a monitored Windows group | High | 2 | Approved access change |
| PRIV-002 | New account receives Windows 4672 or appears as the actor in a Linux sudo record targeting root within 15 minutes | Medium | 1 and 3 | Provisioning or setup |
| AUDIT-001 | Each Windows 1102 even if the actor is unavailable | High | 4 | Authorized maintenance |

Record 5 changes Readers membership and should produce no finding by default.
Review the actor, target, event timestamps and approved change records.
Privilege assignment or a sudo record alone does not prove abuse or command success.

- ACCT-001 uses global expected_accounts and expected_creators lists. Either
  match suppresses creation review only. Empty lists mean review every named
  creation. Missing Linux creator data cannot match a creator exception.
  Avoid broad exceptions because names may repeat across machines or domains.
- PRIV-001 groups are exact case-insensitive names. Defaults are Administrators,
  Domain Admins and Enterprise Admins. Configure localized names explicitly.
  See [Microsoft group events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management)
  for additions 4728/4732/4756 and removals 4729/4733/4757. Earlier imports
  classified removals as other. Existing rows are not reclassified.
- PRIV-002 requires matching OS, host and account. Windows names ignore case,
  Linux accounts preserve case. Only the first qualifying record strictly after
  the latest creation through the inclusive minutes limit triggers. A missing
  hostname or actor prevents correlation. Cross-host domain activity is missed.
- Other administrative rules emit once per matching event. Structured account
  and group fields are needed. Free-text-only exports may lack those fields.
  AUDIT-001 has only enable and severity settings. It excludes Linux log deletion.

## MITRE ATT&CK

These reference links describe possible behavior. A matching event cannot
establish malicious intent. Alert details use the current rule guidance
and linked evidence. The database does not store a historical ATT&CK version.

| Rule | Official reference | Tactic | Mapping rationale |
|---|---|---|---|
| AUTH-001 | Unmapped | — | Failures alone lack method or source context. |
| AUTH-002 | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) | Credential Access | Concentrated retries suggest brute force. The credential method is unknown. |
| AUTH-003 | Unmapped | — | A later success cannot prove use of compromised credentials. |
| AUTH-004 | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | Credential Access | Many accounts share a source. Password reuse remains unverified. |
| ACCT-001 | [T1136 Create Account](https://attack.mitre.org/techniques/T1136/) | Persistence | Creation is recorded but account scope may be unknown. |
| PRIV-001 | [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | Persistence, Privilege Escalation | Applies to additions only. Removals lack this behavior. |
| PRIV-002 | Unmapped | — | Timing alone cannot identify an escalation mechanism. |
| AUDIT-001 | [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) | Defense Impairment | Event 1102 records clearing of the security log. |

All eight rules default to enabled. Severity choices are Low, Medium, High
and Critical. Disabling ACCT-001 leaves creation evidence available for
PRIV-002. Disabled rules produce no new findings. Previously stored alerts
retain their original severity even if the same evidence matches again.
The dashboard High severity metric counts High only, excluding Critical.
