# Analytics rules

> **Tested in Microsoft Sentinel, on 2026-12-21 and 22.** All nine rules ran on Sentinel's own schedule and raised the alerts they should. The first seven also ran on events that the Azure Monitor Agent collected from a real server. The last two have only been tested with made-up events. See [What was tested](#what-was-tested).

| File | Alerts on | Severity | Runs every |
| --- | --- | --- | --- |
| [`BPFTPBruteForce.yaml`](BPFTPBruteForce.yaml) | 10 or more failed logins for one account from one address in 5 minutes | High | 5 minutes |
| [`BPFTPPasswordSpray.yaml`](BPFTPPasswordSpray.yaml) | Failed logins for 5 or more accounts from one address in 10 minutes | High | 5 minutes |
| [`BPFTPMassDownload.yaml`](BPFTPMassDownload.yaml) | 100 or more finished downloads by one account in 10 minutes | Medium | 5 minutes |
| [`BPFTPMassDelete.yaml`](BPFTPMassDelete.yaml) | 50 or more deleted files by one account in 10 minutes | Medium | 5 minutes |
| [`BPFTPAddressBanned.yaml`](BPFTPAddressBanned.yaml) | An address that the server banned, or blocked for a time | Medium | 5 minutes |
| [`BPFTPLimitedMode.yaml`](BPFTPLimitedMode.yaml) | A server in limited mode because its license expired | High | 5 minutes |
| [`BPFTPSecureProtocolError.yaml`](BPFTPSecureProtocolError.yaml) | FTPS (TLS) or SFTP (SSH) errors | Low | 1 hour |
| [`BPFTPLogOutputStopped.yaml`](BPFTPLogOutputStopped.yaml) | A server that could not write one of its logs, or lost lines of it | High | 5 minutes |
| [`BPFTPHeartbeatMissing.yaml`](BPFTPHeartbeatMissing.yaml) | A server whose heartbeats stopped 30 minutes ago | Medium | 5 minutes |

The files are generated from the [Sigma rules](../../sigma/) by [`build_analytics_rules.py`](../tools/build_analytics_rules.py). Only `BPFTPHeartbeatMissing.yaml` is not, because Sigma cannot say that an event did not arrive. To change a threshold in your own workspace only, edit `Threshold` in the query of the rule.

Two exceptions come from the Sigma rules too. Refused SSH keys are not counted as failed logins, because an SSH client usually offers all its keys before the password. An address that somebody adds to the list to allow it is not a ban.

## Is the server still sending events?

The last two rules in the table watch the logs themselves. They need a server build later than 2027.0.0.1 BETA, in the Business or Enterprise edition or in the trial. With other servers they stay quiet.

- **A log output stopped.** The server writes an event when it cannot write one of its logs, and one when the log works again. You get an alert for the first, and for the second only if lines were lost. So a long outage can give two alerts, and one of less than a minute at most one. When the Windows Event Log itself fails, the first event cannot arrive. Then only the second one, or the missing heartbeats, tell you.
- **The heartbeats stopped.** The server writes a heartbeat to the Windows Event Log every 5 minutes. When none has arrived for 30 minutes, the server is down, its events do not reach Microsoft Sentinel, or somebody turned the heartbeats off. Each silence gives one alert, also when you stop a server on purpose.

You can change the 5 minutes in the server under **Settings > Logging > Log Health**. The rule finds the interval itself and waits for three of them, but at least 30 minutes:

- It needs two heartbeats to start.
- After a change to more than 30 minutes, you get two alerts before the rule knows the new interval.
- It cannot watch a server with an interval of 6 hours or more.

To wait longer than 30 minutes, edit `Silence` in the query of the rule.

## If the server hides names or addresses

The Enterprise edition can [write a hash](../parsers/README.md#hidden-names-addresses-and-paths) in place of user names and addresses, or leave them out. Choose the hash:

- **With hashes the rules find the same**, because the same name or address always has the same hash. The alert shows the hash. Sentinel makes an account entity from it, but no IP entity.
- **Without them, the four rules that count raise no alert.** The rules for brute force and password spraying need the names and the addresses. The rules for mass downloads and mass deletes need the names.

Two things are different with hashes too:

- Each server makes its own hashes. So attempts on several servers do not add up.
- An alert about a ban does not say which address it was. The server also hides whether an address was banned or allowed, so an address that somebody adds to allow it raises the same alert.

## Install

The [template](../DEPLOY.md) installs the rules, with the function and the workbook. To install them by hand instead:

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
- An alert comes 6 to 11 minutes after the event arrived. The rule for FTPS and SFTP errors runs once an hour, so its alert can take 66 minutes.
- Sentinel gives an alert the start and end time of the look-back, a whole day. The custom details `FirstEvent` and `LastEvent` say when its events happened.
- A long attack gives one alert for each window. Sentinel puts alerts with the same address and account in one incident for five hours. Alerts from the rules on single events share one incident a day. If your workspace is in the Microsoft Defender portal, Defender groups the alerts itself and does not use these settings.
- Events that arrive more than a day late are not counted.
- A burst that reaches the threshold while the rule is off does not give an alert later.
- A change to a rule can restart its schedule. An alert from the minutes around the change can then come twice, or not at all.
- The query needs to know the schedule. If you change how often a rule runs or how far it looks back, change `Frequency` or `LookBack` in its query too.
- Sentinel leaves out account entities with [names that many computers share](https://learn.microsoft.com/azure/sentinel/entities-reference), such as "admin" and "root". Alerts about failed logins, downloads and deletes show the name as the custom detail `Account` too. Sentinel's [health table](https://learn.microsoft.com/azure/sentinel/health-audit) then calls the run a partial success.
- An alert shows at most 20 accounts, addresses and servers, and five messages, and cuts long names and messages. Sentinel [drops a detail](https://learn.microsoft.com/azure/sentinel/surface-custom-details-in-alerts) that does not fit into 2 KB, and a client can send very long names. The counts are complete. For the rules on single events, the count is the detail `Events`.

## Alerts in the Defender portal

If your workspace is in the [Microsoft Defender portal](https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal), as those of many new customers are, the incidents are there on the page **Cases** or **Incidents**. That page can open with the filter **Priority score: 15 - 100**. In our test workspace Defender gave every incident of these rules a score of 2 or less, so the list was empty until the filter was removed. Defender works out the score itself, and it can be different in your workspace.

## Check the rules in your workspace

Try 20 logins with a wrong password, for one account and within one minute. The server blocks your address for a while after the first few, but still logs each attempt. The alert is there 6 to 11 minutes later:

````kusto
SecurityAlert
| where TimeGenerated > ago(1h) and AlertName startswith 'BulletProof FTP Server'
| project TimeGenerated, AlertName, AlertSeverity, Entities
````

## What was tested

In a Microsoft Sentinel workspace, on 2026-12-21 and 22:

- **With a real server.** On 2026-12-22 the Azure Monitor Agent collected the events of a test build on Windows Server 2022, while FTP, FTPS and SFTP clients guessed passwords, downloaded and deleted many files, and sent broken handshakes. Each of the first seven rules raised one alert: for 24 failed logins for 11 accounts, 13 of them for one account, 133 downloads, 62 deletes, a ban, limited mode, and a TLS and an SSH error. A separate count of the events gave the same numbers, with one exception: see the next point. The rules that run every 5 minutes needed 7 to 9 minutes from the first event, and the hourly rule 53 minutes. Two refused SSH keys before a right password raised nothing.
- **The number of events in an alert.** In that run, the alert about the two errors said `Events: 1`, because Sentinel shows equal values once. The rules on single events now give the total. Copies of the changed rules ran in the workspace on the same events, and a fourth copy on 12 refused requests of five kinds. Each alert showed the right number.
- **On Sentinel's schedule.** The rules ran for three hours in two rounds, while made-up events came in, from 5 seconds to 25 minutes late. All 48 alerts that should come came, each of them once, also for bursts that arrived in two parts. Nine bursts and events that should stay quiet did, for example one login short of the threshold.
- **Hostile names.** In three more rounds, clients sent a name of 4,000 characters, and long names full of quotes, Chinese characters or emoji. 40 addresses had a failed handshake in one hour, and 30 were banned at once. All 32 alerts came, and none lost a detail.
- **What an alert shows.** The address and the account arrived as entities, also for `DOMAIN\name` accounts and IPv6 addresses. The server is an entity in the alerts on single events, and a custom detail in the others. `FirstEvent` and `LastEvent` were the times of the events.
- **On real events that were put in by hand.** 2027.0.0.1 BETA wrote 857 events during a test with FTP clients. A newer test build wrote 692 with FTP, FTPS and SFTP clients. The rules raised exactly the alerts that a separate count of the same events gives, each rule at least one.
- **Exceptions.** Twelve refused SSH keys raised no alert, and ten wrong passwords with five refused keys raised one alert that counts ten. An address on the list of allowed addresses raised none.
- **Hidden values.** A temporary rule returned a made-up event with a hash in place of the name and the address. Its alert showed both hashes, with an account entity and without an IP entity.
- **The two rules for the server's own logs, with made-up events only.** Copies of both ran on Sentinel's schedule, with the events written into their queries. Eleven events on six servers gave the six alerts that should come, also one that arrived 24 minutes late. A log that works again without a loss gave none, and neither did a heartbeat. The heartbeats of 16 servers gave the 11 alerts that should come in the first 100 minutes. Servers that kept sending gave none, also with one heartbeat an hour. On the query engine, 320 runs of the heartbeat rule and 42 of the other gave the same alerts as a separate count. No build that you can download writes these events yet, so no real server has been tested with these two rules.
- **Speed.** With a million made-up events a day, a query usually took 1 to 4 seconds. The slowest of 63 runs took 22 seconds.

For every change, [`tests/test_sentinel_rules.py`](../../tests/test_sentinel_rules.py) checks that thresholds, windows, grouping, exceptions, severity and ATT&CK tags are the same as in Sigma, and that the files follow [Microsoft's format](https://learn.microsoft.com/azure/sentinel/isv/sentinel-analytic-rules-creation). It also runs the published queries on a simulated schedule, on the [samples](../../samples/) and on bursts that arrive late, in parts, or from a server whose clock is ahead. The queries run in [`kql_lite.py`](../tools/kql_lite.py), a small interpreter written for these tests, not a Kusto engine.
