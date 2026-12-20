# Microsoft Sentinel

Planned: parsers for the BulletProof FTP Server events (collected with the Azure Monitor Agent or sent directly), a workbook and analytics rules.

## Admin changes (event 8001), not tested

Event 8001 is written each time an administrator changes a server setting or a user or group account in the console or the service (not with the `bpftpserver_adduser` command-line tool, whose changes are in the admin audit file only), one event per changed value, in the Business and Enterprise editions and the trial (setting **Admin changes**, on by default). A password, key or other secret is `(hidden)` in both values. Reference: [Admin Audit](https://bpftpserver.com/docs/admin/audit).

Collected with the Azure Monitor Agent into the **Event** table (data collection rule XPath `Application!*[System[Provider[@Name='BulletProof FTP Server']]]`), this query lists the last 7 days of admin changes. It reads the nine values by position, in the order of the field table, so it works whether or not the values carry names. `V` returns a value with or without a `Name` attribute, and an empty value as empty. It has not been run against a live Sentinel workspace.

| Position | Field | Meaning |
| --- | --- | --- |
| 1 | `User` | The Windows account that made the change, `DOMAIN\name` (not an FTP account) |
| 2 | `Machine` | The computer it was made on |
| 3 | `Origin` | `local console`, or `remote desktop from` the client's name and address |
| 4 | `Program` | `console` or `service` |
| 5 | `Page` | The settings page, or `User accounts` / `Groups` |
| 6 | `Setting` | `section/key`; for an account the section is the account name |
| 7 | `Action` | `added`, `changed` or `removed` |
| 8 | `OldValue` | The value before; `(none)` when it did not exist, `(hidden)` for a secret |
| 9 | `NewValue` | The value after, shown the same way |

```kusto
let V = (d:dynamic) { iff(isnotnull(d["#text"]), tostring(d["#text"]), iff(isnotnull(d["@Name"]), "", tostring(d))) };
Event
| where TimeGenerated > ago(7d)
| where EventLog == "Application" and Source == "BulletProof FTP Server" and EventID == 8001
| extend D = parse_xml(EventData).DataItem.EventData.Data
| project TimeGenerated, User = V(D[0]), Machine = V(D[1]), Origin = V(D[2]),
          Program = V(D[3]), Page = V(D[4]), Setting = V(D[5]), Action = V(D[6]),
          OldValue = V(D[7]), NewValue = V(D[8])
| order by TimeGenerated desc
```
