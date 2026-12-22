# Two synthetic SOC investigations

Follow the [sample setup](../README.md#reproduce-the-dashboard) first.
Both cases use SYNTH-LAB and UTC. Use the IDs shown in your own database
because import order changes local IDs. All assessments below are examples.

## 1. Did a successful login follow repeated failures?

**Question.** AUTH-001, AUTH-002 and AUTH-003 all concern the same account.
Do they represent three independent incidents?

1. Open Event Explorer. Enter `demo` as the username and `192.0.2.10` as the
   source IP. Leave Outcome blank so the successful login stays visible.
2. Inspect the records for February 1, 2026, reading from oldest to newest.
   Ten 4625 failures occur from 10:00:00 through 10:00:09. A 4624 success
   follows at 10:00:10.
3. Compare evidence in Security Alerts. AUTH-001 references the first five
   failures, AUTH-002 all ten, and AUTH-003 all eleven events. Their overlapping
   evidence explains why the alert count exceeds the number of sequences.
4. Set AUTH-003 to **In Progress** and save a review. Filter Reports to its
   alert ID. Check that the Markdown file contains all eleven events.

**Example note**

> Ten failures in ten seconds preceded a success for demo from 192.0.2.10.
> The cadence warrants review. Check whether the IP belongs to a service
> retrying stale credentials and confirm the login with the account owner.
> Request session activity before deciding whether access was unauthorized.

**Comparison.** Switch to `192.0.2.20` and clear the username. Five different
accounts fail at 10:30:11–10:30:15. AUTH-004 counts distinct names. The logs
cannot establish whether the same password was used.

## 2. Was new administrator access authorized?

Filter Event Explorer to February 2, 2026 and host `SYNTH-LAB`. Leave the
username blank to see the actions of both the creator and the new account.

| UTC | Evidence | Interpretation |
|---|---|---|
| 10:00 | 4720 · demo.admin creates demo.new | ACCT-001 requests review under empty exception lists |
| 10:01 | 4732 · demo.new joins Administrators | PRIV-001 matches a configured group |
| 10:02 | 4672 · demo.new receives special privileges | PRIV-002 links this logon to the earlier creation |
| 10:03 | 1102 · demo.new clears the audit log | AUDIT-001 warrants separate review |
| 10:04 | 4732 · demo.new joins Readers | Readers is outside the default monitored groups |

Open PRIV-002 and verify its two supporting events. Compare the actor and
member fields in PRIV-001. The administrator creating an account and the
account receiving access are different identities.

**Example note**

> The new account received administrator membership and appeared in a log
> clearing event within three minutes of creation. Verify the provisioning
> ticket, approved membership and maintenance window independently. Request
> forwarded logs to assess continuity. The timing alone cannot prove intent.

**Follow-up exercise.** Add Readers to the monitored group list and rerun
detection. Expect one additional group alert. Restoring defaults preserves
saved findings, including this extra alert. Use the read-only administrative
demo if you want to compare settings without adding alerts.

[Reports screen with eight synthetic alerts](screenshots/reports.png)
