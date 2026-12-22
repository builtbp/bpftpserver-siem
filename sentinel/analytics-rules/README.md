# Analytics rules

> **Not yet run in Microsoft Sentinel.** These are drafts, checked offline only. [What is checked](#what-is-checked) says what that covers, and [Check in a live workspace](#check-in-a-live-workspace) says what is left.

| File | Alerts on | Severity | Runs every |
| --- | --- | --- | --- |
| [`BPFTPBruteForce.yaml`](BPFTPBruteForce.yaml) | 10 or more failed logins for one account from one address in 5 minutes | High | 5 minutes |
| [`BPFTPPasswordSpray.yaml`](BPFTPPasswordSpray.yaml) | Failed logins for 5 or more accounts from one address in 10 minutes | High | 5 minutes |
| [`BPFTPMassDownload.yaml`](BPFTPMassDownload.yaml) | 100 or more finished downloads by one account in 10 minutes | Medium | 5 minutes |
| [`BPFTPMassDelete.yaml`](BPFTPMassDelete.yaml) | 50 or more deleted files by one account in 10 minutes | Medium | 5 minutes |
| [`BPFTPAddressBanned.yaml`](BPFTPAddressBanned.yaml) | An address added to the server's ban list | Medium | 5 minutes |
| [`BPFTPLimitedMode.yaml`](BPFTPLimitedMode.yaml) | A server in limited mode because its license expired | High | 5 minutes |
| [`BPFTPSecureProtocolError.yaml`](BPFTPSecureProtocolError.yaml) | FTPS (TLS) or SFTP (SSH) errors | Low | 1 hour |

The files are generated from the [Sigma rules](../../sigma/) by [`build_analytics_rules.py`](../tools/build_analytics_rules.py). To change a threshold in your own workspace only, edit `Threshold` in the query of the rule.

## Install

The [template](../DEPLOY.md) installs the rules, with the function and the workbook. To install them by hand:

1. Install [`BPFTPEvents`](../parsers/README.md#install-bpftpevents) first. Every rule reads from it.
2. In Microsoft Sentinel, open **Analytics**, choose **Create > Scheduled query rule** and copy the values from the file. The files use the format of [Microsoft's own rules](https://github.com/Azure/Azure-Sentinel), which the portal cannot import.
3. The mass download and mass delete rules need events that are off by default in the server. Turn on file activity under **Settings > Logging > Events > Windows Event Log**.

## Late events

Events can arrive late, for example after a server was offline. Microsoft's [usual advice](https://learn.microsoft.com/azure/sentinel/ingestion-delay) is to give each event to the one run in which it arrived. That is right for single events, but it splits a burst that arrives over two runs, and each half can stay under the threshold.

So every rule looks back a full day, and uses the time an event arrived like this:

- **Rules that count events in a window** alert in the run where the count reaches the threshold. The query counts the events of the window that have arrived, and how many of them had arrived by the run before. If the run before had enough of them already, the rule stays quiet. A burst gives one alert, even if half of it arrives an hour later. More events in the same window do not repeat it.
- **Rules on single events** count each event in the first run that can see it.

Sentinel runs a query about five minutes after the time it is scheduled for, but `now()` is still the scheduled time. Events that arrive in those five minutes are left to the next run. Otherwise both runs would count them.

What to know about this:

- Windows are fixed, as in the [Sigma rules](../../sigma/README.md#time-windows). A burst that is split by the end of a window can stay under the threshold, or give two alerts.
- A long attack gives one alert for each window. Sentinel puts alerts with the same address and account in one incident for five hours. Alerts from the rules on single events share one incident a day.
- Events that arrive more than a day late are not counted.
- A burst that reaches the threshold while the rule is off does not give an alert later.
- A change to a rule can restart its schedule. An alert from the minutes around the change can then come twice, or not at all.
- The query needs to know the schedule. If you change how often a rule runs or how far it looks back, change `Frequency` or `LookBack` in its query too.
- Sentinel can leave out account entities with [names such as "admin" and "root"](https://learn.microsoft.com/azure/sentinel/entities-reference). Alerts about failed logins, downloads and deletes show the name as the custom detail `Account` too.

## What is checked

[`tests/test_sentinel_rules.py`](../../tests/test_sentinel_rules.py) checks that thresholds, windows, grouping, severity and ATT&CK tags are the same as in Sigma, and that the files follow Microsoft's format. It also runs the published queries on a simulated schedule:

- On the [sample traffic](../../samples/), each rule finds the same accounts and addresses as its Sigma rule, once.
- Bursts that arrive late, in parts, across two runs, or from a server whose clock is ahead give one alert. So does each window in random traffic.

The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests. It is not a Kusto engine. The queries were also checked with Microsoft's KQL language service (`@kusto/language-service-next` 12.4.1), which found no errors.

## Check in a live workspace

These points cannot be proved offline. Turn on [health monitoring](https://learn.microsoft.com/azure/sentinel/enable-monitoring) for the first one, and let the rules run for a day.

1. **The runs of a rule follow each other without a gap.** `Step` should be 5 minutes, or 1 hour for the FTPS or SFTP rule. It is empty for the first run:

   ````kusto
   _SentinelHealth()
   | where TimeGenerated > ago(1d) and SentinelResourceName startswith 'BulletProof FTP Server'
   | extend WindowEnd = todatetime(ExtendedProperties['QueryEndTimeUTC'])
   | sort by SentinelResourceName asc, WindowEnd asc
   | extend Step = iff(SentinelResourceName == prev(SentinelResourceName), WindowEnd - prev(WindowEnd), timespan(null))
   | summarize Runs = count() by SentinelResourceName, Step
   ````

2. **`now()` is the scheduled time.** Every alert stores the query it ran, and the time that `now()` stood for. `QueryNow` and `WindowEnd` should be less than a second apart, and `TimeGenerated` about five minutes later:

   ````kusto
   SecurityAlert
   | where AlertName startswith 'BulletProof FTP Server'
   | extend Extra = parse_json(ExtendedProperties)
   | extend QueryNow = todatetime(extract(@'query_now = datetime\(([^)]+)\)', 1, tostring(Extra['Query'])))
   | project TimeGenerated, AlertName, QueryNow, WindowEnd = todatetime(Extra['Query End Time UTC'])
   ````

3. **One burst gives one alert.** Fail 12 logins for one account within two minutes, a few times during the day. Then block the server's access to Azure for 20 minutes, fail 12 logins in that time, and open it again. Every row of this query should have one brute force alert, at most about ten minutes after the last event arrived:

   ````kusto
   BPFTPEvents
   | where TimeGenerated > ago(1d) and EventID == 2003 and isnotempty(ClientIP) and isnotempty(User)
   | summarize FailedLogins = count(), LastArrived = max(IngestionTime) by WindowStart = bin(TimeGenerated, 5m), ClientIP, User
   | where FailedLogins >= 10
   ````

4. **Alerts show who and where.** Open an incident. It should list the address, and the account unless its name is one that Sentinel leaves out.

5. **The queries are fast enough.** Each run reads one day of events. On your busiest server, run a query in **Logs** and look at its duration in the query details.
