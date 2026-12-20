# Microsoft Sentinel

Planned: parsers for the BulletProof FTP Server events (collected with the Azure Monitor Agent or sent directly), a workbook and analytics rules.

## Admin changes (event 8001), not tested

Event 8001 is written each time an administrator changes a server setting or a user or group account, one event per changed value, in the Business and Enterprise editions and the trial (setting **Admin changes**, on by default). A password, key or other secret is `(hidden)` in both values. Reference: [Admin Audit](https://bpftpserver.com/docs/admin/audit).

Collected with the Azure Monitor Agent into the **Event** table (data collection rule XPath `Application!*[System[Provider[@Name='BulletProof FTP Server']]]`), this query reads the named fields. It has not been run against a live Sentinel workspace.

| Position | Field | Meaning |
| --- | --- | --- |
| 1 | `User` | The Windows account that made the change, `DOMAIN
ame` (not an FTP account) |
| 2 | `Machine` | The computer it was made on |
| 3 | `Origin` | `local console`, or `remote desktop from` the client's name and address |
| 4 | `Program` | `console` or `service` |
| 5 | `Page` | The settings page, or `User accounts` / `Groups` |
| 6 | `Setting` | `section/key`; for an account the section is the account name |
| 7 | `Action` | `added`, `changed` or `removed` |
| 8 | `OldValue` | The value before; `(none)` when it did not exist, `(hidden)` for a secret |
| 9 | `NewValue` | The value after, shown the same way |

```kusto
Event
| where TimeGenerated > ago(7d)
| where EventLog == "Application" and Source == "BulletProof FTP Server" and EventID == 8001
| extend X = parse_xml(EventData)
| mv-apply D = X.DataItem.EventData.Data on (
    summarize F = make_bag(bag_pack(tostring(D["@Name"]), tostring(D["#text"])))
  )
| project TimeGenerated, Computer, User = tostring(F.User), Origin = tostring(F.Origin),
          Program = tostring(F.Program), Page = tostring(F.Page), Setting = tostring(F.Setting),
          Action = tostring(F.Action), OldValue = tostring(F.OldValue), NewValue = tostring(F.NewValue)
| order by TimeGenerated desc
```
